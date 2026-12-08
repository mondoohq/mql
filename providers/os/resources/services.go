// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"sync"

	"github.com/cockroachdb/errors"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/services"
)

func initService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) != 1 {
		return args, nil, nil
	}

	x, ok := args["name"]
	if !ok {
		return nil, nil, errors.New("cannot initialize service, need at least a name to look it up")
	}

	name := x.Value.(string)
	if name == "" {
		return nil, nil, errors.New("cannot look for a service with an empty name")
	}

	lookupName := services.NormalizeServiceLookupName(name)

	if runtime.HasRecording {
		recordedArgs, err := runtime.ResourceFromRecording("service", lookupName)
		if err != nil {
			return nil, nil, err
		}
		if recordedArgs != nil {
			res, err := CreateResource(runtime, "service", recordedArgs)
			if err != nil {
				return nil, nil, err
			}
			return nil, res, nil
		}
	}
	all, err := sharedServices(runtime)
	if err != nil {
		return nil, nil, err
	}
	osm, err := all.serviceManager()
	if err != nil {
		log.Debug().Err(err).Msg("mql[service]> could not resolve service manager")
		return nil, nil, errors.New("cannot find service manager")
	}

	// Windows has no per-service lookup: Get enumerates every service, so
	// resolve through the services list the runtime already caches.
	if _, ok := osm.(*services.WindowsServiceManager); ok {
		return initServiceFromList(runtime, lookupName)
	}

	var svc *services.Service
	if find := services.ListFinder(osm); find != nil {
		// This manager's Get lists every service to find one. A policy
		// asks for dozens of services, so list once and search that.
		var listed []*services.Service
		listed, err = all.allServices()
		if err == nil {
			svc, err = find(listed, name)
		}
	} else {
		svc, err = osm.Get(name)
	}
	if err != nil {
		if errors.Is(err, services.ErrServiceNotFound) {
			return nil, missingServiceResource(runtime, lookupName), nil
		}
		return nil, nil, err
	}

	res, err := createServiceResource(runtime, svc)
	if err != nil {
		return nil, nil, err
	}

	return nil, res, nil
}

// servicesCreateLock makes concurrent lookups share one services resource:
// CreateResource checks and stores in two steps, so parallel callers could
// each build, and each enumerate, their own.
var servicesCreateLock sync.Mutex

// sharedServices returns the connection's services resource, the one every
// lookup shares.
func sharedServices(runtime *plugin.Runtime) (*mqlServices, error) {
	servicesCreateLock.Lock()
	obj, err := CreateResource(runtime, "services", nil)
	servicesCreateLock.Unlock()
	if err != nil {
		return nil, err
	}
	return obj.(*mqlServices), nil
}

func initServiceFromList(runtime *plugin.Runtime, lookupName string) (map[string]*llx.RawData, plugin.Resource, error) {
	all, err := sharedServices(runtime)
	if err != nil {
		return nil, nil, err
	}
	svc, err := all.byName(lookupName)
	if err != nil {
		return nil, nil, err
	}
	if svc == nil {
		return nil, missingServiceResource(runtime, lookupName), nil
	}
	return nil, svc, nil
}

func createServiceResource(runtime *plugin.Runtime, service *services.Service) (plugin.Resource, error) {
	return CreateResource(runtime, "service", map[string]*llx.RawData{
		"name":        llx.StringData(service.Name),
		"description": llx.StringData(service.Description),
		"installed":   llx.BoolData(service.Installed),
		"enabled":     llx.BoolData(service.Enabled),
		"masked":      llx.BoolData(service.Masked),
		"running":     llx.BoolData(service.Running),
		"type":        llx.StringData(service.Type),
		"static":      llx.BoolData(service.Static),
	})
}

func missingServiceResource(runtime *plugin.Runtime, name string) plugin.Resource {
	res := &mqlService{}
	res.MqlRuntime = runtime
	res.Name = plugin.TValue[string]{Data: name, State: plugin.StateIsSet}
	res.Description.State = plugin.StateIsSet | plugin.StateIsNull
	res.Installed = plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}
	res.Running = plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}
	res.Type.State = plugin.StateIsSet | plugin.StateIsNull
	res.Enabled = plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}
	res.Masked = plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}
	res.Static = plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}
	res.__id, _ = res.id()
	return res
}
func (x *mqlService) id() (string, error) {
	return x.Name.Data, nil
}

type mqlServicesInternal struct {
	lock          sync.Mutex
	namedServices map[string]*mqlService
	// lookupLock serializes byName, which cannot hold lock across GetList
	// because list takes lock itself.
	lookupLock sync.Mutex

	managerOnce sync.Once
	manager     services.OSServiceManager
	managerErr  error

	listOnce sync.Once
	listed   []*services.Service
	listErr  error
}

// serviceManager resolves the connection's service manager once. Resolving
// it probes the target for its init system, which every service() lookup
// repeated.
func (x *mqlServices) serviceManager() (services.OSServiceManager, error) {
	x.managerOnce.Do(func() {
		conn := x.MqlRuntime.Connection.(shared.Connection)
		x.manager, x.managerErr = services.ResolveManager(conn)
		if x.manager == nil && x.managerErr == nil {
			x.managerErr = errors.New("cannot find service manager")
		}
	})
	return x.manager, x.managerErr
}

// allServices lists the connection's services once, for the services list
// and for service() lookups on a manager that can only find a service by
// listing them all.
func (x *mqlServices) allServices() ([]*services.Service, error) {
	x.listOnce.Do(func() {
		osm, err := x.serviceManager()
		if err != nil {
			x.listErr = err
			return
		}
		x.listed, x.listErr = osm.List()
	})
	return x.listed, x.listErr
}

// byName returns the listed service with that name, nil when there is none.
// It serves the Windows lookup (initServiceFromList), where service names are
// case-insensitive: `service('winrm')` is the WinRM service. An exact match
// wins, and the service returned keeps its canonical name.
func (x *mqlServices) byName(name string) (*mqlService, error) {
	x.lookupLock.Lock()
	defer x.lookupLock.Unlock()

	list := x.GetList()
	if list.Error != nil {
		return nil, list.Error
	}

	x.lock.Lock()
	defer x.lock.Unlock()
	// A list replayed from a recording never ran list, so nothing indexed it.
	if x.namedServices == nil {
		x.namedServices = make(map[string]*mqlService, len(list.Data))
		for i := range list.Data {
			if svc, ok := list.Data[i].(*mqlService); ok {
				x.namedServices[svc.Name.Data] = svc
			}
		}
	}
	if svc, ok := x.namedServices[name]; ok {
		return svc, nil
	}
	for i := range list.Data {
		if svc, ok := list.Data[i].(*mqlService); ok && strings.EqualFold(svc.Name.Data, name) {
			return svc, nil
		}
	}
	return nil, nil
}

func (x *mqlServices) list() ([]any, error) {
	x.lock.Lock()
	defer x.lock.Unlock()

	// find suitable service manager
	if _, err := x.serviceManager(); err != nil {
		// there are valid cases where this error is happening, eg. you run a service query in
		// asset filters for non-supported providers
		log.Debug().Err(err).Msg("mql[services]> could not retrieve services list")
		return nil, errors.New("cannot find service manager")
	}

	// retrieve all system services
	services, err := x.allServices()
	if err != nil {
		log.Debug().Err(err).Msg("mql[services]> could not retrieve service list")
		return nil, errors.Wrap(err, "could not retrieve service list")
	}
	log.Debug().Int("services", len(services)).Msg("mql[services]> running services")

	// convert to any{}
	mqlSrvs := []any{}

	for i := range services {
		srv := services[i]

		mqlSrv, err := createServiceResource(x.MqlRuntime, srv)
		if err != nil {
			return nil, err
		}

		mqlSrvs = append(mqlSrvs, mqlSrv.(*mqlService))
	}

	return mqlSrvs, x.refreshCache(mqlSrvs)
}

func (x *mqlServices) refreshCache(all []any) error {
	if all == nil {
		raw := x.GetList()
		if raw.Error != nil {
			return raw.Error
		}
		all = raw.Data
	}

	x.namedServices = map[string]*mqlService{}
	for i := range all {
		service := all[i].(*mqlService)
		x.namedServices[service.Name.Data] = service
	}

	return nil
}

// processes returns the processes the service runs. Systemd keeps them in the
// control group of the service's unit, and launchd reports the process of a
// job in its listing of the system domain. Other service managers are not
// read, which is an error rather than an empty list.
func (x *mqlService) processes() ([]any, error) {
	if !x.Installed.Data {
		// no service by that name: nothing runs it
		return []any{}, nil
	}

	var pids []int64
	switch x.Type.Data {
	case "systemd":
		conn := x.MqlRuntime.Connection.(shared.Connection)
		var err error
		pids, err = services.SystemdServicePids(conn, x.Name.Data, x.Running.Data)
		if err != nil {
			return nil, classifyFsError(err)
		}
	case "launchd":
		all, err := sharedServices(x.MqlRuntime)
		if err != nil {
			return nil, err
		}
		listed, err := all.allServices()
		if err != nil {
			return nil, err
		}
		for _, svc := range listed {
			if svc.Name == x.Name.Data && svc.Pid != 0 {
				pids = append(pids, svc.Pid)
				break
			}
		}
	default:
		return nil, errors.New("service processes are not read for " + x.Type.Data)
	}
	return listedProcesses(x.MqlRuntime, pids)
}
