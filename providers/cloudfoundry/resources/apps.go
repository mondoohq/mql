// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/cloudfoundry/connection"
	"go.mondoo.com/mql/types"
)

// ---- apps

type appRecord struct {
	GUID      string     `json:"guid"`
	Name      string     `json:"name"`
	State     string     `json:"state"`
	CreatedAt *time.Time `json:"created_at"`
	UpdatedAt *time.Time `json:"updated_at"`
	Lifecycle struct {
		Type string `json:"type"`
		Data struct {
			Buildpacks []string `json:"buildpacks"`
			Stack      *string  `json:"stack"`
		} `json:"data"`
	} `json:"lifecycle"`
	Metadata      metadata `json:"metadata"`
	Relationships struct {
		Space toOne `json:"space"`
	} `json:"relationships"`
}

type mqlCloudfoundryAppInternal struct {
	spaceGUID string

	lock        sync.Mutex
	dropletDone bool
	dropletErr  error
	dropletRes  *mqlCloudfoundryDroplet
}

func (r *mqlCloudfoundry) apps() ([]any, error) {
	recs, err := fetchAll[appRecord](r.MqlRuntime, "/v3/apps")
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(recs))
	for i := range recs {
		rec := &recs[i]
		item, err := CreateResource(r.MqlRuntime, "cloudfoundry.app", map[string]*llx.RawData{
			"__id":           llx.StringData("cloudfoundry.app/" + rec.GUID),
			"id":             llx.StringData(rec.GUID),
			"name":           llx.StringData(rec.Name),
			"state":          llx.StringData(rec.State),
			"lifecycleType":  llx.StringData(rec.Lifecycle.Type),
			"buildpackNames": llx.ArrayData(stringsAsAny(rec.Lifecycle.Data.Buildpacks), types.String),
			"stackName":      stringOrNil(rec.Lifecycle.Data.Stack),
			"createdAt":      llx.TimeDataPtr(rec.CreatedAt),
			"updatedAt":      llx.TimeDataPtr(rec.UpdatedAt),
			"labels":         stringMapData(rec.Metadata.Labels),
			"annotations":    stringMapData(rec.Metadata.Annotations),
		})
		if err != nil {
			return nil, err
		}
		item.(*mqlCloudfoundryApp).spaceGUID = rec.Relationships.Space.guid()
		out = append(out, item)
	}
	return out, nil
}

func findApp(runtime *plugin.Runtime, guid string) (*mqlCloudfoundryApp, error) {
	if guid == "" {
		return nil, nil
	}
	root, err := rootOf(runtime)
	if err != nil {
		return nil, err
	}
	items, err := resourcesOf[*mqlCloudfoundryApp](root.GetApps())
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		if item.Id.Data == guid {
			return item, nil
		}
	}
	return nil, nil
}

func (a *mqlCloudfoundryApp) space() (*mqlCloudfoundrySpace, error) {
	space, err := findSpace(a.MqlRuntime, a.spaceGUID)
	if err != nil {
		return nil, err
	}
	if space == nil {
		a.Space.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return space, nil
}

func (a *mqlCloudfoundryApp) processes() ([]any, error) {
	root, err := rootOf(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	procs, err := root.allProcesses()
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, p := range procs {
		if p.appGUID == a.Id.Data {
			out = append(out, p)
		}
	}
	return out, nil
}

func (a *mqlCloudfoundryApp) routes() ([]any, error) {
	root, err := rootOf(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return filterAny(root.GetRoutes(), func(x *mqlCloudfoundryRoute) bool {
		for _, guid := range x.appGUIDs {
			if guid == a.Id.Data {
				return true
			}
		}
		return false
	})
}

func (a *mqlCloudfoundryApp) serviceBindings() ([]any, error) {
	root, err := rootOf(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return filterAny(root.GetServiceBindings(), func(x *mqlCloudfoundryServiceBinding) bool { return x.appGUID == a.Id.Data })
}

type dropletRecord struct {
	GUID       string  `json:"guid"`
	State      string  `json:"state"`
	Image      *string `json:"image"`
	Stack      *string `json:"stack"`
	Buildpacks []struct {
		Name          string  `json:"name"`
		Version       *string `json:"version"`
		BuildpackName *string `json:"buildpack_name"`
		DetectOutput  *string `json:"detect_output"`
	} `json:"buildpacks"`
	CreatedAt *time.Time `json:"created_at"`
}

func (d *dropletRecord) buildpackDicts() []any {
	out := make([]any, 0, len(d.Buildpacks))
	for _, b := range d.Buildpacks {
		entry := map[string]any{"name": b.Name, "version": nil, "buildpackName": nil, "detectOutput": nil}
		if b.Version != nil {
			entry["version"] = *b.Version
		}
		if b.BuildpackName != nil {
			entry["buildpackName"] = *b.BuildpackName
		}
		if b.DetectOutput != nil {
			entry["detectOutput"] = *b.DetectOutput
		}
		out = append(out, entry)
	}
	return out
}

// droplet returns the droplet the app runs, or null for an app that has
// none yet.
func (a *mqlCloudfoundryApp) droplet() (*mqlCloudfoundryDroplet, error) {
	a.lock.Lock()
	defer a.lock.Unlock()
	if !a.dropletDone {
		a.dropletDone = true
		a.dropletRes, a.dropletErr = a.fetchDroplet()
	}
	if a.dropletErr == nil && a.dropletRes == nil {
		a.Droplet.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return a.dropletRes, a.dropletErr
}

func (a *mqlCloudfoundryApp) fetchDroplet() (*mqlCloudfoundryDroplet, error) {
	var rec dropletRecord
	err := cfConn(a.MqlRuntime).Get(context.Background(), "/v3/apps/"+a.Id.Data+"/droplets/current", nil, &rec)
	if connection.IsResourceNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, connection.Classify(err)
	}
	item, err := CreateResource(a.MqlRuntime, "cloudfoundry.droplet", map[string]*llx.RawData{
		"__id":       llx.StringData("cloudfoundry.droplet/" + rec.GUID),
		"id":         llx.StringData(rec.GUID),
		"state":      llx.StringData(rec.State),
		"image":      stringOrNil(rec.Image),
		"stackName":  stringOrNil(rec.Stack),
		"buildpacks": llx.ArrayData(rec.buildpackDicts(), types.Dict),
		"createdAt":  llx.TimeDataPtr(rec.CreatedAt),
	})
	if err != nil {
		return nil, err
	}
	return item.(*mqlCloudfoundryDroplet), nil
}

func (a *mqlCloudfoundryApp) sshEnabled() (bool, error) {
	var res struct {
		Enabled bool `json:"enabled"`
	}
	if err := cfConn(a.MqlRuntime).Get(context.Background(), "/v3/apps/"+a.Id.Data+"/ssh_enabled", nil, &res); err != nil {
		return false, connection.Classify(err)
	}
	return res.Enabled, nil
}

// variableNames returns the sorted names of the variables in the answer of
// the API. The values are never decoded.
func variableNames(raw json.RawMessage) ([]string, error) {
	var vars map[string]json.RawMessage
	if len(raw) != 0 {
		if err := json.Unmarshal(raw, &vars); err != nil {
			return nil, err
		}
	}
	names := make([]string, 0, len(vars))
	for name := range vars {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

func (a *mqlCloudfoundryApp) environmentVariableNames() ([]any, error) {
	var res struct {
		Var json.RawMessage `json:"var"`
	}
	if err := cfConn(a.MqlRuntime).Get(context.Background(), "/v3/apps/"+a.Id.Data+"/environment_variables", nil, &res); err != nil {
		return nil, connection.Classify(err)
	}
	names, err := variableNames(res.Var)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	return stringsAsAny(names), nil
}

// ---- processes

type processRecord struct {
	GUID        string `json:"guid"`
	Type        string `json:"type"`
	Instances   int64  `json:"instances"`
	MemoryInMB  int64  `json:"memory_in_mb"`
	DiskInMB    int64  `json:"disk_in_mb"`
	HealthCheck struct {
		Type string `json:"type"`
	} `json:"health_check"`
	CreatedAt     *time.Time `json:"created_at"`
	UpdatedAt     *time.Time `json:"updated_at"`
	Relationships struct {
		App toOne `json:"app"`
	} `json:"relationships"`
}

type mqlCloudfoundryProcessInternal struct {
	appGUID string
}

// allProcesses reads the processes of all apps once.
func (r *mqlCloudfoundry) allProcesses() ([]*mqlCloudfoundryProcess, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.processesDone {
		return r.processes, r.processesErr
	}
	r.processesDone = true
	recs, err := fetchAll[processRecord](r.MqlRuntime, "/v3/processes")
	if err != nil {
		r.processesErr = err
		return nil, err
	}
	for i := range recs {
		rec := &recs[i]
		item, err := CreateResource(r.MqlRuntime, "cloudfoundry.process", map[string]*llx.RawData{
			"__id":            llx.StringData("cloudfoundry.process/" + rec.GUID),
			"id":              llx.StringData(rec.GUID),
			"type":            llx.StringData(rec.Type),
			"instanceCount":   llx.IntData(rec.Instances),
			"instances":       llx.IntData(rec.Instances),
			"memoryMb":        llx.IntData(rec.MemoryInMB),
			"diskMb":          llx.IntData(rec.DiskInMB),
			"healthCheckType": llx.StringData(rec.HealthCheck.Type),
			"createdAt":       llx.TimeDataPtr(rec.CreatedAt),
			"updatedAt":       llx.TimeDataPtr(rec.UpdatedAt),
		})
		if err != nil {
			r.processesErr = err
			r.processes = nil
			return nil, err
		}
		p := item.(*mqlCloudfoundryProcess)
		p.appGUID = rec.Relationships.App.guid()
		r.processes = append(r.processes, p)
	}
	return r.processes, nil
}

func (p *mqlCloudfoundryProcess) app() (*mqlCloudfoundryApp, error) {
	app, err := findApp(p.MqlRuntime, p.appGUID)
	if err != nil {
		return nil, err
	}
	if app == nil {
		p.App.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return app, nil
}

// ---- routes

type routeRecord struct {
	GUID         string `json:"guid"`
	Protocol     string `json:"protocol"`
	Host         string `json:"host"`
	Path         string `json:"path"`
	Port         *int64 `json:"port"`
	URL          string `json:"url"`
	Destinations []struct {
		App struct {
			GUID    string `json:"guid"`
			Process struct {
				Type string `json:"type"`
			} `json:"process"`
		} `json:"app"`
		Port     *int64  `json:"port"`
		Protocol *string `json:"protocol"`
	} `json:"destinations"`
	CreatedAt     *time.Time `json:"created_at"`
	UpdatedAt     *time.Time `json:"updated_at"`
	Relationships struct {
		Domain toOne `json:"domain"`
		Space  toOne `json:"space"`
	} `json:"relationships"`
}

func (r *routeRecord) destinationDicts() []any {
	out := make([]any, 0, len(r.Destinations))
	for _, d := range r.Destinations {
		entry := map[string]any{"appId": d.App.GUID, "processType": d.App.Process.Type, "port": nil, "protocol": nil}
		if d.Port != nil {
			entry["port"] = *d.Port
		}
		if d.Protocol != nil {
			entry["protocol"] = *d.Protocol
		}
		out = append(out, entry)
	}
	return out
}

// appGUIDs returns the apps the route leads to, each once.
func (r *routeRecord) appGUIDs() []string {
	seen := map[string]bool{}
	out := []string{}
	for _, d := range r.Destinations {
		if d.App.GUID == "" || seen[d.App.GUID] {
			continue
		}
		seen[d.App.GUID] = true
		out = append(out, d.App.GUID)
	}
	return out
}

type mqlCloudfoundryRouteInternal struct {
	domainGUID string
	spaceGUID  string
	appGUIDs   []string
}

func (r *mqlCloudfoundry) routes() ([]any, error) {
	recs, err := fetchAll[routeRecord](r.MqlRuntime, "/v3/routes")
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(recs))
	for i := range recs {
		rec := &recs[i]
		item, err := CreateResource(r.MqlRuntime, "cloudfoundry.route", map[string]*llx.RawData{
			"__id":         llx.StringData("cloudfoundry.route/" + rec.GUID),
			"id":           llx.StringData(rec.GUID),
			"host":         llx.StringData(rec.Host),
			"path":         llx.StringData(rec.Path),
			"url":          llx.StringData(rec.URL),
			"protocol":     llx.StringData(rec.Protocol),
			"port":         intOrNil(rec.Port),
			"destinations": llx.ArrayData(rec.destinationDicts(), types.Dict),
			"createdAt":    llx.TimeDataPtr(rec.CreatedAt),
			"updatedAt":    llx.TimeDataPtr(rec.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		route := item.(*mqlCloudfoundryRoute)
		route.domainGUID = rec.Relationships.Domain.guid()
		route.spaceGUID = rec.Relationships.Space.guid()
		route.appGUIDs = rec.appGUIDs()
		out = append(out, item)
	}
	return out, nil
}

func (x *mqlCloudfoundryRoute) domain() (*mqlCloudfoundryDomain, error) {
	root, err := rootOf(x.MqlRuntime)
	if err != nil {
		return nil, err
	}
	domains, err := resourcesOf[*mqlCloudfoundryDomain](root.GetDomains())
	if err != nil {
		return nil, err
	}
	for _, d := range domains {
		if d.Id.Data == x.domainGUID {
			return d, nil
		}
	}
	x.Domain.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (x *mqlCloudfoundryRoute) space() (*mqlCloudfoundrySpace, error) {
	space, err := findSpace(x.MqlRuntime, x.spaceGUID)
	if err != nil {
		return nil, err
	}
	if space == nil {
		x.Space.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return space, nil
}

func (x *mqlCloudfoundryRoute) apps() ([]any, error) {
	root, err := rootOf(x.MqlRuntime)
	if err != nil {
		return nil, err
	}
	want := make(map[string]bool, len(x.appGUIDs))
	for _, g := range x.appGUIDs {
		want[g] = true
	}
	return filterAny(root.GetApps(), func(a *mqlCloudfoundryApp) bool { return want[a.Id.Data] })
}

// ---- service instances and bindings

type serviceInstanceRecord struct {
	GUID          string   `json:"guid"`
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	Tags          []string `json:"tags"`
	LastOperation *struct {
		State string `json:"state"`
	} `json:"last_operation"`
	CreatedAt     *time.Time `json:"created_at"`
	UpdatedAt     *time.Time `json:"updated_at"`
	Relationships struct {
		Space toOne `json:"space"`
	} `json:"relationships"`
}

type mqlCloudfoundryServiceInstanceInternal struct {
	spaceGUID string
}

func (r *mqlCloudfoundry) serviceInstances() ([]any, error) {
	recs, err := fetchAll[serviceInstanceRecord](r.MqlRuntime, "/v3/service_instances")
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(recs))
	for i := range recs {
		rec := &recs[i]
		state := llx.NilData
		if rec.LastOperation != nil {
			state = llx.StringData(rec.LastOperation.State)
		}
		item, err := CreateResource(r.MqlRuntime, "cloudfoundry.serviceInstance", map[string]*llx.RawData{
			"__id":      llx.StringData("cloudfoundry.serviceInstance/" + rec.GUID),
			"id":        llx.StringData(rec.GUID),
			"name":      llx.StringData(rec.Name),
			"type":      llx.StringData(rec.Type),
			"tags":      llx.ArrayData(stringsAsAny(rec.Tags), types.String),
			"state":     state,
			"createdAt": llx.TimeDataPtr(rec.CreatedAt),
			"updatedAt": llx.TimeDataPtr(rec.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		item.(*mqlCloudfoundryServiceInstance).spaceGUID = rec.Relationships.Space.guid()
		out = append(out, item)
	}
	return out, nil
}

func (s *mqlCloudfoundryServiceInstance) space() (*mqlCloudfoundrySpace, error) {
	space, err := findSpace(s.MqlRuntime, s.spaceGUID)
	if err != nil {
		return nil, err
	}
	if space == nil {
		s.Space.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return space, nil
}

func (s *mqlCloudfoundryServiceInstance) bindings() ([]any, error) {
	root, err := rootOf(s.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return filterAny(root.GetServiceBindings(), func(x *mqlCloudfoundryServiceBinding) bool { return x.serviceInstanceGUID == s.Id.Data })
}

type serviceBindingRecord struct {
	GUID          string     `json:"guid"`
	Name          *string    `json:"name"`
	Type          string     `json:"type"`
	CreatedAt     *time.Time `json:"created_at"`
	UpdatedAt     *time.Time `json:"updated_at"`
	Relationships struct {
		App             toOne `json:"app"`
		ServiceInstance toOne `json:"service_instance"`
	} `json:"relationships"`
}

type mqlCloudfoundryServiceBindingInternal struct {
	appGUID             string
	serviceInstanceGUID string
}

func (r *mqlCloudfoundry) serviceBindings() ([]any, error) {
	recs, err := fetchAll[serviceBindingRecord](r.MqlRuntime, "/v3/service_credential_bindings")
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(recs))
	for i := range recs {
		rec := &recs[i]
		item, err := CreateResource(r.MqlRuntime, "cloudfoundry.serviceBinding", map[string]*llx.RawData{
			"__id":      llx.StringData("cloudfoundry.serviceBinding/" + rec.GUID),
			"id":        llx.StringData(rec.GUID),
			"name":      stringOrNil(rec.Name),
			"type":      llx.StringData(rec.Type),
			"createdAt": llx.TimeDataPtr(rec.CreatedAt),
			"updatedAt": llx.TimeDataPtr(rec.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		b := item.(*mqlCloudfoundryServiceBinding)
		b.appGUID = rec.Relationships.App.guid()
		b.serviceInstanceGUID = rec.Relationships.ServiceInstance.guid()
		out = append(out, item)
	}
	return out, nil
}

func (b *mqlCloudfoundryServiceBinding) app() (*mqlCloudfoundryApp, error) {
	app, err := findApp(b.MqlRuntime, b.appGUID)
	if err != nil {
		return nil, err
	}
	if app == nil {
		b.App.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return app, nil
}

func (b *mqlCloudfoundryServiceBinding) serviceInstance() (*mqlCloudfoundryServiceInstance, error) {
	root, err := rootOf(b.MqlRuntime)
	if err != nil {
		return nil, err
	}
	items, err := resourcesOf[*mqlCloudfoundryServiceInstance](root.GetServiceInstances())
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		if item.Id.Data == b.serviceInstanceGUID {
			return item, nil
		}
	}
	b.ServiceInstance.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlCloudfoundryApp) stack() (*mqlCloudfoundryStack, error) {
	s, err := stackNamed(a.MqlRuntime, &a.StackName)
	if err != nil {
		return nil, err
	}
	if s == nil {
		a.Stack.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s, nil
}

func (a *mqlCloudfoundryApp) buildpacks() ([]any, error) {
	if len(a.BuildpackNames.Data) == 0 {
		return []any{}, nil
	}
	root, err := rootOf(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	all, err := resourcesOf[*mqlCloudfoundryBuildpack](root.GetBuildpacks())
	if err != nil {
		return nil, err
	}
	stack := ""
	if a.StackName.State&plugin.StateIsNull == 0 {
		stack = a.StackName.Data
	}
	return buildpacksNamed(a.BuildpackNames.Data, stack, all), nil
}

func (d *mqlCloudfoundryDroplet) stack() (*mqlCloudfoundryStack, error) {
	s, err := stackNamed(d.MqlRuntime, &d.StackName)
	if err != nil {
		return nil, err
	}
	if s == nil {
		d.Stack.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s, nil
}
