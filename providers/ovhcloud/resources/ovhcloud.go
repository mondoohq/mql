// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func (r *mqlOvhcloud) id() (string, error) {
	return "ovhcloud", nil
}

func (r *mqlOvhcloud) cloudProjects() ([]any, error) {
	var ids []string
	if err := apiGet(r.MqlRuntime, "/cloud/project", "publicCloudProject:apiovh:get", &ids); err != nil {
		return nil, err
	}
	return fetchEach(r.MqlRuntime, ids, newCloudProject)
}

func (r *mqlOvhcloud) domains() ([]any, error) {
	var names []string
	if err := apiGet(r.MqlRuntime, "/domain", "domain:apiovh:get", &names); err != nil {
		return nil, err
	}
	return fetchEach(r.MqlRuntime, names, newDomain)
}

// mqlOvhcloudInternal caches the hosted zone names, which both dnsZones and
// every domain's dnsZone need.
type mqlOvhcloudInternal struct {
	zoneLock    sync.Mutex
	zoneList    []string
	zoneSet     map[string]bool
	zoneFetched bool
}

// zoneNames returns the names of the hosted DNS zones, read once.
func (r *mqlOvhcloud) zoneNames() ([]string, map[string]bool, error) {
	r.zoneLock.Lock()
	defer r.zoneLock.Unlock()
	if r.zoneFetched {
		return r.zoneList, r.zoneSet, nil
	}
	var names []string
	if err := apiGet(r.MqlRuntime, "/domain/zone", "dnsZone:apiovh:get", &names); err != nil {
		return nil, nil, err
	}
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	r.zoneList, r.zoneSet, r.zoneFetched = names, set, true
	return names, set, nil
}

func (r *mqlOvhcloud) dnsZones() ([]any, error) {
	names, _, err := r.zoneNames()
	if err != nil {
		return nil, err
	}
	return fetchEach(r.MqlRuntime, names, newDomainZone)
}

func (r *mqlOvhcloud) dedicatedServers() ([]any, error) {
	var names []string
	if err := apiGet(r.MqlRuntime, "/dedicated/server", "dedicatedServer:apiovh:get", &names); err != nil {
		return nil, err
	}
	return fetchEach(r.MqlRuntime, names, newDedicatedServer)
}

// detailFetchConcurrency bounds the parallel detail reads behind a v1 list,
// which returns identifiers only.
const detailFetchConcurrency = 8

// fetchEach builds one resource per identifier with fetch, in parallel, and
// keeps the order of ids. A service deleted between the list and the detail
// read (404) is skipped; any other failure fails the list, since a shorter
// list would satisfy every assertion made about it.
func fetchEach(runtime *plugin.Runtime, ids []string, fetch func(*plugin.Runtime, string) (plugin.Resource, error)) ([]any, error) {
	results := make([]plugin.Resource, len(ids))
	errs := make([]error, len(ids))

	var wg sync.WaitGroup
	sem := make(chan struct{}, detailFetchConcurrency)
	for i := range ids {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i], errs[i] = fetch(runtime, ids[i])
		}(i)
	}
	wg.Wait()

	res := make([]any, 0, len(ids))
	for i := range ids {
		if errs[i] != nil {
			if isNotFoundErr(errs[i]) {
				continue
			}
			return nil, errs[i]
		}
		if results[i] != nil {
			res = append(res, results[i])
		}
	}
	return res, nil
}

// newResource is CreateResource with the resource type spelled once.
func newResource[T plugin.Resource](runtime *plugin.Runtime, name string, args map[string]*llx.RawData) (T, error) {
	var zero T
	res, err := CreateResource(runtime, name, args)
	if err != nil {
		return zero, err
	}
	return res.(T), nil
}
