// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/rs/zerolog/log"

	"github.com/hashicorp/nomad/api"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/nomad/connection"
	"go.mondoo.com/mql/types"
)

type mqlNomadJobInternal struct {
	detail        once[*jobDetail]
	namespaceName string
	parentID      string
}

// jobDetail is what the provider keeps of the full job document: the node
// pool, the version and the decoded task groups. The rest of the document,
// which can be large and carries the driver configuration and environment of
// every task, is dropped once it is decoded.
type jobDetail struct {
	nodePool string
	version  *int64
	groups   []TaskGroup
}

func decodeJobDetail(job *api.Job) *jobDetail {
	d := &jobDetail{}
	if job.NodePool != nil {
		d.nodePool = *job.NodePool
	}
	if job.Version != nil {
		v := int64(*job.Version)
		d.version = &v
	}
	d.groups = make([]TaskGroup, 0, len(job.TaskGroups))
	for _, tg := range job.TaskGroups {
		if tg != nil {
			d.groups = append(d.groups, DecodeTaskGroup(tg))
		}
	}
	return d
}

// jobDetailWorkers bounds the concurrent detail requests of a prefetch.
const jobDetailWorkers = 8

// jobDetailPrefetch reads the details of all jobs concurrently once a query
// shows that it walks the jobs: the second job that asks for its detail
// starts the prefetch. A query on one job stays one request.
type jobDetailPrefetch struct {
	mu      sync.Mutex
	asked   map[string]bool
	started bool
	details map[string]*jobDetail
}

// take hands out a prefetched detail once; the job keeps it from then on.
func (p *jobDetailPrefetch) take(key string) *jobDetail {
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.details[key]
	delete(p.details, key)
	return d
}

// claim reports whether the caller should run the prefetch now, and which
// jobs asked before it and read, or are reading, their detail themselves.
// With force it starts on the first call. The caller's own key is not among
// the skipped ones, since it reads its detail from the prefetch.
func (p *jobDetailPrefetch) claim(key string, force bool) (map[string]bool, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started {
		return nil, false
	}
	if p.asked == nil {
		p.asked = map[string]bool{}
	}
	if !force && len(p.asked) == 0 {
		p.asked[key] = true
		return nil, false
	}
	p.started = true
	skip := p.asked
	p.asked = nil
	delete(skip, key)
	return skip, true
}

// run reads the detail of each job in jobs with a bounded number of workers.
// A failed read is logged and left out; that job then reads its detail
// itself and reports the error.
func (p *jobDetailPrefetch) run(jobs []*mqlNomadJob, fetch func(*mqlNomadJob) (*jobDetail, error)) {
	results := make([]*jobDetail, len(jobs))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(jobDetailWorkers, len(jobs)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				d, err := fetch(jobs[i])
				if err != nil {
					log.Debug().Err(err).Str("job", jobs[i].__id).Msg("nomad> prefetch of job detail failed")
					continue
				}
				results[i] = d
			}
		}()
	}
	for i := range jobs {
		next <- i
	}
	close(next)
	wg.Wait()

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.details == nil {
		p.details = make(map[string]*jobDetail, len(jobs))
	}
	for i, d := range results {
		if d != nil {
			p.details[jobs[i].__id] = d
		}
	}
}

func jobKey(namespace, id string) string {
	return namespace + "/" + id
}

func (r *mqlNomadJob) id() (string, error) {
	return jobKey(r.namespaceName, r.Id.Data), nil
}

func (r *mqlNomad) jobs() ([]any, error) {
	client := nomadClient(r.MqlRuntime)
	// The list carries the job metadata only when asked for with meta=true.
	opts := &api.JobListOptions{Fields: &api.JobListFields{Meta: true}}
	jobs, err := paginate(namespacedQuery(r.MqlRuntime), func(q *api.QueryOptions) ([]*api.JobListStub, *api.QueryMeta, error) {
		return client.Jobs().ListOptions(opts, q)
	})
	if err != nil {
		return nil, connection.Classify(err)
	}
	sort.Slice(jobs, func(i, j int) bool {
		if jobs[i].Namespace != jobs[j].Namespace {
			return jobs[i].Namespace < jobs[j].Namespace
		}
		return jobs[i].ID < jobs[j].ID
	})
	res := make([]any, 0, len(jobs))
	for _, j := range jobs {
		if j == nil {
			continue
		}
		job, err := newJob(r.MqlRuntime, j)
		if err != nil {
			return nil, err
		}
		res = append(res, job)
	}
	return res, nil
}

func newJob(runtime *plugin.Runtime, j *api.JobListStub) (*mqlNomadJob, error) {
	ns := j.Namespace
	if ns == "" {
		ns = "default"
	}
	obj, err := CreateResource(runtime, "nomad.job", map[string]*llx.RawData{
		"__id":          llx.StringData(jobKey(ns, j.ID)),
		"id":            llx.StringData(j.ID),
		"name":          llx.StringData(j.Name),
		"type":          llx.StringData(j.Type),
		"status":        llx.StringData(j.Status),
		"stop":          llx.BoolData(j.Stop),
		"priority":      llx.IntData(int64(j.Priority)),
		"datacenters":   llx.ArrayData(stringList(j.Datacenters), types.String),
		"periodic":      llx.BoolData(j.Periodic),
		"parameterized": llx.BoolData(j.ParameterizedJob),
		"meta":          llx.MapData(stringMap(j.Meta), types.String),
		"submittedAt":   llx.TimeDataPtr(nanosTime(j.SubmitTime)),
	})
	if err != nil {
		return nil, err
	}
	job := obj.(*mqlNomadJob)
	job.namespaceName = ns
	job.parentID = j.ParentID
	return job, nil
}

// findJob resolves a job through the cached job list. It returns nil when
// the job is not in the list, for example a job that was purged.
func findJob(runtime *plugin.Runtime, namespace, id string) (*mqlNomadJob, error) {
	root, err := rootNomad(runtime)
	if err != nil {
		return nil, err
	}
	byKey, err := root.jobsByKey.get(func() (map[string]*mqlNomadJob, error) {
		return indexList(root.GetJobs(), func(j *mqlNomadJob) string { return j.__id })
	})
	if err != nil {
		return nil, err
	}
	return byKey[jobKey(namespace, id)], nil
}

// readJobDetail reads the full job document and keeps only what the fields
// below need.
func readJobDetail(job *mqlNomadJob) (*jobDetail, error) {
	j, _, err := nomadClient(job.MqlRuntime).Jobs().Info(job.Id.Data, &api.QueryOptions{Namespace: job.namespaceName})
	if err != nil {
		return nil, connection.Classify(err)
	}
	if j == nil {
		return nil, fmt.Errorf("nomad.job %q in namespace %q returned no data", job.Id.Data, job.namespaceName)
	}
	return decodeJobDetail(j), nil
}

// prefetchJobDetails reads the details of all listed jobs concurrently. It
// runs at most once per connection; force starts it without waiting for a
// second job to ask.
func prefetchJobDetails(runtime *plugin.Runtime, key string, force bool) error {
	root, err := rootNomad(runtime)
	if err != nil {
		return err
	}
	skip, ok := root.jobDetails.claim(key, force)
	if !ok {
		return nil
	}
	list := root.GetJobs()
	if list.Error != nil {
		return list.Error
	}
	jobs := make([]*mqlNomadJob, 0, len(list.Data))
	for _, j := range list.Data {
		// The jobs that asked before the prefetch read their own detail.
		if job := j.(*mqlNomadJob); !skip[job.__id] {
			jobs = append(jobs, job)
		}
	}
	root.jobDetails.run(jobs, readJobDetail)
	return nil
}

func (r *mqlNomadJob) fetchDetail() (*jobDetail, error) {
	return r.detail.get(func() (*jobDetail, error) {
		root, err := rootNomad(r.MqlRuntime)
		if err != nil {
			return nil, err
		}
		if d := root.jobDetails.take(r.__id); d != nil {
			return d, nil
		}
		if err := prefetchJobDetails(r.MqlRuntime, r.__id, false); err != nil {
			return nil, err
		}
		if d := root.jobDetails.take(r.__id); d != nil {
			return d, nil
		}
		return readJobDetail(r)
	})
}

func (r *mqlNomadJob) namespace() (*mqlNomadNamespace, error) {
	ns, err := findNamespace(r.MqlRuntime, r.namespaceName)
	if err != nil {
		return nil, err
	}
	if ns == nil {
		r.Namespace.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return ns, nil
}

func (r *mqlNomadJob) nodePool() (*mqlNomadNodePool, error) {
	job, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	pool, err := findNodePool(r.MqlRuntime, job.nodePool)
	if err != nil {
		return nil, err
	}
	if pool == nil {
		r.NodePool.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return pool, nil
}

func (r *mqlNomadJob) parent() (*mqlNomadJob, error) {
	if r.parentID != "" {
		job, err := findJob(r.MqlRuntime, r.namespaceName, r.parentID)
		if err != nil {
			return nil, err
		}
		if job != nil {
			return job, nil
		}
	}
	r.Parent.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlNomadJob) version() (int64, error) {
	job, err := r.fetchDetail()
	if err != nil {
		return 0, err
	}
	if job.version == nil {
		r.Version.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *job.version, nil
}

func (r *mqlNomadJob) taskGroups() ([]any, error) {
	job, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(job.groups))
	for _, group := range job.groups {
		groupID := jobKey(r.namespaceName, r.Id.Data) + "/" + group.Name

		tasks := make([]any, 0, len(group.Tasks))
		for _, t := range group.Tasks {
			task, err := CreateResource(r.MqlRuntime, "nomad.job.task", map[string]*llx.RawData{
				"__id":          llx.StringData(groupID + "/" + t.Name),
				"name":          llx.StringData(t.Name),
				"driver":        llx.StringData(t.Driver),
				"user":          llx.StringData(t.User),
				"image":         llx.StringData(t.Image),
				"privileged":    llx.BoolData(t.Privileged),
				"networkMode":   llx.StringData(t.NetworkMode),
				"capAdd":        llx.ArrayData(stringList(t.CapAdd), types.String),
				"driverVolumes": llx.ArrayData(stringList(t.DriverVolumes), types.String),
				"volumeMounts":  llx.ArrayData(t.VolumeMounts, types.Dict),
				"meta":          llx.MapData(stringMap(t.Meta), types.String),
			})
			if err != nil {
				return nil, err
			}
			tasks = append(tasks, task)
		}

		obj, err := CreateResource(r.MqlRuntime, "nomad.job.taskGroup", map[string]*llx.RawData{
			"__id":        llx.StringData(groupID),
			"name":        llx.StringData(group.Name),
			"count":       llx.IntData(group.Count),
			"networkMode": llx.StringData(group.NetworkMode),
			"meta":        llx.MapData(stringMap(group.Meta), types.String),
			"volumes":     llx.ArrayData(group.Volumes, types.Dict),
			"hostVolumes": llx.ArrayData(stringList(group.HostVolumes), types.String),
			"tasks":       llx.ArrayData(tasks, types.Resource("nomad.job.task")),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

func (r *mqlNomadJob) usesRawExec() (bool, error) {
	job, err := r.fetchDetail()
	if err != nil {
		return false, err
	}
	for _, g := range job.groups {
		for _, t := range g.Tasks {
			if t.Driver == "raw_exec" {
				return true, nil
			}
		}
	}
	return false, nil
}

func (r *mqlNomadJob) hasPrivilegedTask() (bool, error) {
	job, err := r.fetchDetail()
	if err != nil {
		return false, err
	}
	for _, g := range job.groups {
		for _, t := range g.Tasks {
			if t.Privileged {
				return true, nil
			}
		}
	}
	return false, nil
}

func (r *mqlNomadJob) aclPolicies() ([]any, error) {
	root, err := rootNomad(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	byJob, err := root.jobPolicies.get(func() (map[string][]any, error) {
		list := root.GetAclPolicies()
		if list.Error != nil {
			return nil, list.Error
		}
		m := map[string][]any{}
		for _, item := range list.Data {
			if p := item.(*mqlNomadAclPolicy); p.jobID != "" {
				key := jobKey(p.jobNamespace, p.jobID)
				m[key] = append(m[key], p)
			}
		}
		return m, nil
	})
	if err != nil {
		return nil, err
	}
	return nonNil(byJob[r.__id]), nil
}

func (r *mqlNomadJobTaskGroup) id() (string, error) {
	return r.__id, nil
}

func (r *mqlNomadJobTask) id() (string, error) {
	return r.__id, nil
}

func initNomadJob(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id, ok := stringArg(args, "id")
	if !ok {
		return nil, nil, errors.New("nomad.job requires an id")
	}
	if ns, ok := stringArg(args, "namespaceName"); ok {
		job, err := findJob(runtime, ns, id)
		if err != nil {
			return nil, nil, err
		}
		if job == nil {
			return nil, nil, fmt.Errorf("nomad.job with id %q in namespace %q not found", id, ns)
		}
		return nil, job, nil
	}
	root, err := rootNomad(runtime)
	if err != nil {
		return nil, nil, err
	}
	list := root.GetJobs()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	var match []*mqlNomadJob
	for _, item := range list.Data {
		if job := item.(*mqlNomadJob); job.Id.Data == id {
			match = append(match, job)
		}
	}
	switch len(match) {
	case 0:
		return nil, nil, fmt.Errorf("nomad.job with id %q not found", id)
	case 1:
		return nil, match[0], nil
	default:
		return nil, nil, fmt.Errorf("nomad.job with id %q exists in %d namespaces, add namespaceName to select one", id, len(match))
	}
}
