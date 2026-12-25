// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/nomad/connection"
)

func jobByID(t *testing.T, list []any, id string) *mqlNomadJob {
	t.Helper()
	for _, j := range list {
		if job := j.(*mqlNomadJob); job.Id.Data == id {
			return job
		}
	}
	t.Fatalf("job %s not found", id)
	return nil
}

// Synthetic: from jobs.json, job-web.json and job-backup.json.
func TestJobs(t *testing.T) {
	f := newFakeNomad(t)
	root := testRoot(t, f)
	jobs := root.GetJobs()
	require.NoError(t, jobs.Error)
	require.Len(t, jobs.Data, 3)

	web := jobByID(t, jobs.Data, "web")
	assert.Equal(t, "prod/web", web.__id)
	assert.Equal(t, "service", web.Type.Data)
	assert.Equal(t, "running", web.Status.Data)
	assert.Equal(t, []any{"dc1"}, web.Datacenters.Data)
	assert.Equal(t, map[string]any{"team": "web"}, web.Meta.Data)
	assert.Equal(t, time.Date(2025, 12, 1, 10, 0, 0, 0, time.UTC), *web.SubmittedAt.Data)
	assert.Equal(t, int64(3), web.GetVersion().Data)
	assert.True(t, web.GetHasPrivilegedTask().Data)
	assert.False(t, web.GetUsesRawExec().Data)

	ns := web.GetNamespace()
	require.NoError(t, ns.Error)
	assert.Equal(t, "prod", ns.Data.Name.Data)
	pool := web.GetNodePool()
	require.NoError(t, pool.Error)
	assert.Equal(t, "prod", pool.Data.Name.Data)
	parent := web.GetParent()
	require.NoError(t, parent.Error)
	assert.True(t, parent.IsNull())

	groups := web.GetTaskGroups()
	require.NoError(t, groups.Error)
	require.Len(t, groups.Data, 1)
	tg := groups.Data[0].(*mqlNomadJobTaskGroup)
	assert.Equal(t, "prod/web/frontend", tg.__id)
	assert.Equal(t, "frontend", tg.Name.Data)
	assert.Equal(t, int64(3), tg.Count.Data)
	assert.Equal(t, "bridge", tg.NetworkMode.Data)
	assert.Equal(t, []any{"tls-certs"}, tg.HostVolumes.Data, "the volume of the node, not its name in the group")
	require.Len(t, tg.Volumes.Data, 2)
	assert.Equal(t, map[string]any{
		"name": "data", "type": "csi", "source": "web-data", "readOnly": false,
		"accessMode": "single-node-writer", "attachmentMode": "file-system", "perAlloc": true,
	}, tg.Volumes.Data[1])

	require.Len(t, tg.Tasks.Data, 2)
	nginx := tg.Tasks.Data[0].(*mqlNomadJobTask)
	assert.Equal(t, "prod/web/frontend/nginx", nginx.__id)
	assert.Equal(t, "docker", nginx.Driver.Data)
	assert.Equal(t, "nginx:1.27", nginx.Image.Data)
	assert.True(t, nginx.Privileged.Data)
	assert.Equal(t, "host", nginx.NetworkMode.Data)
	assert.Equal(t, []any{"NET_ADMIN"}, nginx.CapAdd.Data)
	assert.Equal(t, []any{"/var/run/docker.sock:/var/run/docker.sock"}, nginx.DriverVolumes.Data)
	assert.Equal(t, []any{map[string]any{
		"volume": "certs", "destination": "/etc/nginx/certs", "readOnly": true, "propagationMode": "private",
	}}, nginx.VolumeMounts.Data)
	app := tg.Tasks.Data[1].(*mqlNomadJobTask)
	assert.Equal(t, "1000", app.User.Data)
	assert.False(t, app.Privileged.Data)
	assert.Equal(t, "", app.NetworkMode.Data)

	// The driver configuration holds a registry password and the
	// environment an API key; neither reaches a field.
	for _, task := range tg.Tasks.Data {
		s := fmt.Sprintf("%+v", task)
		assert.NotContains(t, s, "PLACEHOLDER-REGISTRY-PASSWORD")
		assert.NotContains(t, s, "PLACEHOLDER-ENV-SECRET")
	}
	assert.Equal(t, 1, f.hitCount("/v1/job/web"), "every field of the job shares one read")

	backup := jobByID(t, jobs.Data, "backup")
	assert.True(t, backup.GetUsesRawExec().Data)
	assert.False(t, backup.GetHasPrivilegedTask().Data)
	assert.True(t, backup.Periodic.Data)

	child := jobByID(t, jobs.Data, "backup/periodic-1764590400")
	p := child.GetParent()
	require.NoError(t, p.Error)
	require.NotNil(t, p.Data)
	assert.Equal(t, "backup", p.Data.Id.Data)
}

// Synthetic: the namespace option limits the job list to one namespace,
// without it the list asks for all.
func TestJobsNamespaceQuery(t *testing.T) {
	f := newFakeNomad(t)
	var seen []string
	f.override["/v1/jobs"] = func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Query().Get("namespace"))
		_, _ = w.Write([]byte(`[]`))
	}
	_ = testRoot(t, f).GetJobs()
	root2, err := rootNomad(f.runtime(map[string]string{connection.OptionNamespace: "prod"}))
	require.NoError(t, err)
	_ = root2.GetJobs()
	assert.Equal(t, []string{"*", "prod"}, seen)
}

// Synthetic: namespace.jobs finds the jobs of its namespace only, so two
// jobs with the same ID in two namespaces stay apart.
func TestNamespaceJobs(t *testing.T) {
	f := newFakeNomad(t)
	f.respond("/v1/jobs", 200, `[
	  {"ID":"api","Name":"api","Namespace":"default","Type":"service"},
	  {"ID":"api","Name":"api","Namespace":"prod","Type":"batch"}]`)
	root := testRoot(t, f)
	jobs := root.GetJobs()
	require.NoError(t, jobs.Error)
	require.Len(t, jobs.Data, 2)
	assert.NotEqual(t, jobs.Data[0].(*mqlNomadJob).__id, jobs.Data[1].(*mqlNomadJob).__id)
	assert.Equal(t, "service", jobs.Data[0].(*mqlNomadJob).Type.Data)
	assert.Equal(t, "batch", jobs.Data[1].(*mqlNomadJob).Type.Data)

	for _, n := range root.GetNamespaces().Data {
		ns := n.(*mqlNomadNamespace)
		nj := ns.GetJobs()
		require.NoError(t, nj.Error)
		require.Len(t, nj.Data, 1, ns.Name.Data)
		assert.Equal(t, ns.Name.Data, nj.Data[0].(*mqlNomadJob).namespaceName)
	}
}

// Synthetic: from jobs.json; "web" exists once, a duplicated ID is served by
// an override.
func TestInitNomadJob(t *testing.T) {
	f := newFakeNomad(t)
	root := testRoot(t, f)

	_, res, err := initNomadJob(root.MqlRuntime, map[string]*llx.RawData{"id": llx.StringData("web")})
	require.NoError(t, err)
	assert.Equal(t, "prod/web", res.(*mqlNomadJob).__id)

	_, _, err = initNomadJob(root.MqlRuntime, map[string]*llx.RawData{"id": llx.StringData("missing")})
	assert.ErrorContains(t, err, `nomad.job with id "missing" not found`)

	_, _, err = initNomadJob(root.MqlRuntime, map[string]*llx.RawData{})
	assert.Error(t, err)
}

// Synthetic: one ID in two namespaces; no fixture showed this.
func TestInitNomadJobAmbiguous(t *testing.T) {
	f := newFakeNomad(t)
	f.respond("/v1/jobs", http.StatusOK, `[{"ID":"web","Namespace":"prod"},{"ID":"web","Namespace":"default"}]`)
	root := testRoot(t, f)

	_, _, err := initNomadJob(root.MqlRuntime, map[string]*llx.RawData{"id": llx.StringData("web")})
	assert.ErrorContains(t, err, "exists in 2 namespaces")
}

// Synthetic: a job detail without a Version; no fixture showed this.
func TestJobVersionAbsentIsNull(t *testing.T) {
	f := newFakeNomad(t)
	f.respond("/v1/job/web", http.StatusOK, `{"ID":"web","Namespace":"prod"}`)
	root := testRoot(t, f)
	jobs := root.GetJobs()
	require.NoError(t, jobs.Error)

	version := jobByID(t, jobs.Data, "web").GetVersion()
	require.NoError(t, version.Error)
	assert.True(t, version.IsNull(), "an absent version is null, not version 0")
}

// Synthetic: from jobs.json and job-*.json. One job's detail is one request;
// once a second job asks, the rest are prefetched, and the jobs that read
// their own detail are not read again.
func TestJobDetailPrefetch(t *testing.T) {
	f := newFakeNomad(t)
	jobs := testRoot(t, f).GetJobs()
	require.NoError(t, jobs.Error)
	web := jobByID(t, jobs.Data, "web")
	backup := jobByID(t, jobs.Data, "backup")
	child := jobByID(t, jobs.Data, "backup/periodic-1764590400")

	require.NoError(t, web.GetVersion().Error)
	assert.Equal(t, 1, f.hitCount("/v1/job/web"))
	assert.Zero(t, f.hitCount("/v1/job/backup"), "a query on one job reads only its own detail")

	require.NoError(t, backup.GetVersion().Error)
	assert.Equal(t, 1, f.hitCount("/v1/job/backup"))
	assert.Equal(t, 1, f.hitCount("/v1/job/backup/periodic-1764590400"), "the second job starts the prefetch of the rest")
	assert.Equal(t, 1, f.hitCount("/v1/job/web"), "the first job is not read again")

	// The child has no detail fixture, so the prefetch failed for it; the
	// job reads it itself and reports the error.
	assert.Error(t, child.GetVersion().Error)
	assert.Equal(t, 2, f.hitCount("/v1/job/backup/periodic-1764590400"))
}

// Synthetic: from job-web.json (node pool prod) and job-backup.json (default);
// the child job has no detail, as for a job purged after the list was read,
// and is left out.
func TestNodePoolJobs(t *testing.T) {
	f := newFakeNomad(t)
	root := testRoot(t, f)
	pools := map[string]*mqlNomadNodePool{}
	for _, p := range root.GetNodePools().Data {
		pools[p.(*mqlNomadNodePool).Name.Data] = p.(*mqlNomadNodePool)
	}

	prod := pools["prod"].GetJobs()
	require.NoError(t, prod.Error)
	require.Len(t, prod.Data, 1)
	assert.Equal(t, "web", prod.Data[0].(*mqlNomadJob).Id.Data)

	def := pools["default"].GetJobs()
	require.NoError(t, def.Error)
	require.Len(t, def.Data, 1)
	assert.Equal(t, "backup", def.Data[0].(*mqlNomadJob).Id.Data)

	all := pools["all"].GetJobs()
	require.NoError(t, all.Error)
	assert.Equal(t, []any{}, all.Data)
	assert.Equal(t, 1, f.hitCount("/v1/job/web"), "each detail is read once for all pools")
}

// Synthetic: a detail read that the server refuses fails nodePool.jobs
// instead of leaving the job out.
func TestNodePoolJobsForbidden(t *testing.T) {
	f := newFakeNomad(t)
	f.respond("/v1/job/web", http.StatusForbidden, "Permission denied")
	root := testRoot(t, f)
	pool := root.GetNodePools().Data[0].(*mqlNomadNodePool)
	assert.Error(t, pool.GetJobs().Error)
}

// Synthetic: web-vars of acl-policies.json is tied to the web job in prod.
func TestJobAclPolicies(t *testing.T) {
	f := newFakeNomad(t)
	jobs := testRoot(t, f).GetJobs()
	require.NoError(t, jobs.Error)

	web := jobByID(t, jobs.Data, "web").GetAclPolicies()
	require.NoError(t, web.Error)
	assert.Equal(t, []string{"web-vars"}, policyNames(web.Data))

	backup := jobByID(t, jobs.Data, "backup").GetAclPolicies()
	require.NoError(t, backup.Error)
	assert.Equal(t, []any{}, backup.Data)
}

// Synthetic: one ID in two namespaces, selected with namespaceName.
func TestInitNomadJobNamespace(t *testing.T) {
	f := newFakeNomad(t)
	f.respond("/v1/jobs", http.StatusOK, `[{"ID":"web","Namespace":"prod"},{"ID":"web","Namespace":"default"}]`)
	rt := testRoot(t, f).MqlRuntime

	_, res, err := initNomadJob(rt, map[string]*llx.RawData{"id": llx.StringData("web"), "namespaceName": llx.StringData("default")})
	require.NoError(t, err)
	assert.Equal(t, "default/web", res.(*mqlNomadJob).__id)

	_, _, err = initNomadJob(rt, map[string]*llx.RawData{"id": llx.StringData("web"), "namespaceName": llx.StringData("dev")})
	assert.ErrorContains(t, err, `nomad.job with id "web" in namespace "dev" not found`)
}
