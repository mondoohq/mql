// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"maps"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
	"go.mondoo.com/mql/types"
)

// --- Database sub-resources ---

// Engine support for the per-cluster list endpoints, as DigitalOcean
// documents it. A cluster of an engine that cannot hold the thing has none,
// so its list reads empty without a call, the way pools and topics do.

// databaseEngineHasUsers reports whether an engine supports user management.
// The API reference: "User management is not supported for Caching
// clusters." (engine redis).
func databaseEngineHasUsers(engine string) bool {
	return engine != "redis"
}

// databaseEngineHasReplicas reports whether an engine supports read-only
// replicas. The API reference: "Read-only replicas are not supported for
// Caching or Valkey clusters."
func databaseEngineHasReplicas(engine string) bool {
	return engine != "redis" && engine != "valkey"
}

// databaseEngineHasBackups reports whether an engine keeps backups. The API
// reference: "Backups are not supported for Caching or Valkey clusters." The
// Kafka limits page: "DigitalOcean Kafka does not currently support backups."
func databaseEngineHasBackups(engine string) bool {
	switch engine {
	case "redis", "valkey", "kafka":
		return false
	}
	return true
}

func (r *mqlDigitaloceanDatabase) users() ([]any, error) {
	if !databaseEngineHasUsers(r.Engine.Data) {
		return []any{}, nil
	}
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	users, err := paginate(context.Background(), func(c context.Context, o *godo.ListOptions) ([]godo.DatabaseUser, *godo.Response, error) {
		return client.Databases.ListUsers(c, r.Id.Data, o)
	})
	if err != nil {
		return nil, classifyDoError(err)
	}

	all := make([]any, 0, len(users))
	for _, u := range users {
		kafkaGrants, opensearchGrants, err := databaseUserGrants(r.MqlRuntime, r.Id.Data, &u)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.database.user", map[string]*llx.RawData{
			"databaseId":            llx.StringData(r.Id.Data),
			"name":                  llx.StringData(u.Name),
			"role":                  llx.StringData(u.Role),
			"authPlugin":            llx.StringData(databaseUserAuthPlugin(&u)),
			"kafkaAcls":             llx.ArrayData(databaseUserKafkaAcls(&u), types.Dict),
			"opensearchAcls":        llx.ArrayData(databaseUserOpenSearchAcls(&u), types.Dict),
			"kafkaTopicGrants":      kafkaGrants,
			"opensearchIndexGrants": opensearchGrants,
			"mongoDatabases":        llx.ArrayData(databaseUserMongoDatabases(&u), types.String),
			"mongoRole":             llx.StringData(databaseUserMongoRole(&u)),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDigitaloceanDatabaseUser) id() (string, error) {
	return "digitalocean.database.user/" + r.DatabaseId.Data + "/" + r.Name.Data, nil
}

func (r *mqlDigitaloceanDatabase) replicas() ([]any, error) {
	if !databaseEngineHasReplicas(r.Engine.Data) {
		return []any{}, nil
	}
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	replicas, err := paginate(context.Background(), func(c context.Context, o *godo.ListOptions) ([]godo.DatabaseReplica, *godo.Response, error) {
		return client.Databases.ListReplicas(c, r.Id.Data, o)
	})
	if err != nil {
		return nil, classifyDoError(err)
	}

	all := make([]any, 0, len(replicas))
	for i := range replicas {
		rep := &replicas[i]
		res, err := CreateResource(r.MqlRuntime, "digitalocean.database.replica", databaseReplicaArgs(r.Id.Data, rep))
		if err != nil {
			return nil, err
		}
		res.(*mqlDigitaloceanDatabaseReplica).cacheVpcID = rep.PrivateNetworkUUID
		all = append(all, res)
	}
	return all, nil
}

// mqlDigitaloceanDatabaseReplicaInternal keeps the replica's VPC UUID so the
// typed vpc() accessor resolves it from the account's VPC list.
type mqlDigitaloceanDatabaseReplicaInternal struct {
	cacheVpcID string
}

// databaseReplicaArgs maps a read-only replica to its MQL fields. The
// connection blocks also carry the replica's URI, user, and password, which
// are deliberately not surfaced; host, port, and TLS are reported per
// endpoint, and an endpoint the replica does not publish leaves its fields
// null.
func databaseReplicaArgs(databaseID string, rep *godo.DatabaseReplica) map[string]*llx.RawData {
	tags := make([]any, len(rep.Tags))
	for i, t := range rep.Tags {
		tags[i] = t
	}
	pubHost, pubPort, pubSSL := poolConnection(rep.Connection)
	privHost, privPort, privSSL := poolConnection(rep.PrivateConnection)

	// storage_size_mib is omitted when the API does not report it, which
	// decodes to zero; no replica holds zero storage.
	storage := llx.NilData
	if rep.StorageSizeMib > 0 {
		storage = llx.IntData(int64(rep.StorageSizeMib))
	}

	return map[string]*llx.RawData{
		"databaseId":        llx.StringData(databaseID),
		"name":              llx.StringData(rep.Name),
		"region":            llx.StringData(rep.Region),
		"status":            llx.StringData(rep.Status),
		"createdAt":         llx.TimeData(rep.CreatedAt),
		"size":              llx.StringData(rep.Size),
		"tags":              llx.ArrayData(tags, types.String),
		"storageSizeMib":    storage,
		"host":              llx.StringDataPtr(pubHost),
		"port":              llx.IntDataPtr(pubPort),
		"sslEnabled":        llx.BoolDataPtr(pubSSL),
		"privateHost":       llx.StringDataPtr(privHost),
		"privatePort":       llx.IntDataPtr(privPort),
		"privateSslEnabled": llx.BoolDataPtr(privSSL),
	}
}

func (r *mqlDigitaloceanDatabaseReplica) vpc() (*mqlDigitaloceanVpc, error) {
	return resolveVpcRef(r.MqlRuntime, &r.Vpc, r.cacheVpcID)
}

func (r *mqlDigitaloceanDatabaseReplica) id() (string, error) {
	return "digitalocean.database.replica/" + r.DatabaseId.Data + "/" + r.Name.Data, nil
}

// databaseEngineHasPools reports whether an engine supports connection pools.
// DigitalOcean offers PgBouncer pools on PostgreSQL clusters only, including
// PostgreSQL Advanced Edition (engine advanced_pg), whose standby nodes take
// their own read-only pools.
func databaseEngineHasPools(engine string) bool {
	return engine == "pg" || engine == "advanced_pg"
}

func (r *mqlDigitaloceanDatabase) pools() ([]any, error) {
	// No other engine can hold a pool, so it has none, and asking the pools
	// endpoint for one would only turn that empty answer into a failure for
	// this cluster.
	if !databaseEngineHasPools(r.Engine.Data) {
		return []any{}, nil
	}
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	pools, err := paginate(context.Background(), func(c context.Context, o *godo.ListOptions) ([]godo.DatabasePool, *godo.Response, error) {
		return client.Databases.ListPools(c, r.Id.Data, o)
	})
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(pools))
	for _, p := range pools {
		// The pooler's connection URIs embed the pool user's password, so
		// they are deliberately not surfaced; host and port are reported
		// separately for connectivity checks. An endpoint the pool does not
		// publish leaves its fields null rather than reporting a plaintext
		// pool on port zero.
		pubHost, pubPort, pubSSL := poolConnection(p.Connection)
		privHost, privPort, privSSL := poolConnection(p.PrivateConnection)

		res, err := CreateResource(r.MqlRuntime, "digitalocean.database.pool", map[string]*llx.RawData{
			"databaseId":        llx.StringData(r.Id.Data),
			"name":              llx.StringData(p.Name),
			"database":          llx.StringData(p.Database),
			"user":              llx.StringData(p.User),
			"size":              llx.IntData(int64(p.Size)),
			"mode":              llx.StringData(p.Mode),
			"host":              llx.StringDataPtr(pubHost),
			"port":              llx.IntDataPtr(pubPort),
			"sslEnabled":        llx.BoolDataPtr(pubSSL),
			"privateHost":       llx.StringDataPtr(privHost),
			"privatePort":       llx.IntDataPtr(privPort),
			"privateSslEnabled": llx.BoolDataPtr(privSSL),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDigitaloceanDatabasePool) id() (string, error) {
	return "digitalocean.database.pool/" + r.DatabaseId.Data + "/" + r.Name.Data, nil
}

// poolConnection reports a connection pool endpoint's host, port, and TLS
// setting, leaving all three nil when the pool publishes no such endpoint.
//
// Returning nil rather than zero values is the point: a pool with no
// private endpoint must not read as one reachable on port 0 with TLS off,
// because a false on a TLS flag is a claim about something nobody read.
func poolConnection(c *godo.DatabaseConnection) (host *string, port *int64, ssl *bool) {
	if c == nil {
		return nil, nil, nil
	}
	h := c.Host
	p := int64(c.Port)
	s := c.SSL
	return &h, &p, &s
}

// --- VPC Peering ---

func (r *mqlDigitalocean) vpcPeerings() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	peerings, err := paginate(context.Background(), client.VPCs.ListVPCPeerings)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(peerings))
	for _, p := range peerings {
		vpcIds := make([]any, len(p.VPCIDs))
		for i, id := range p.VPCIDs {
			vpcIds[i] = id
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.vpcPeering", map[string]*llx.RawData{
			"id":        llx.StringData(p.ID),
			"name":      llx.StringData(p.Name),
			"vpcIds":    llx.ArrayData(vpcIds, types.String),
			"status":    llx.StringData(string(p.Status)),
			"createdAt": llx.TimeData(p.CreatedAt),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDigitaloceanVpcPeering) id() (string, error) {
	return "digitalocean.vpcPeering/" + r.Id.Data, nil
}

// --- Kubernetes node pools (typed) ---

func (r *mqlDigitaloceanKubernetesCluster) nodePools() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	pools, err := paginate(context.Background(), func(c context.Context, o *godo.ListOptions) ([]*godo.KubernetesNodePool, *godo.Response, error) {
		return client.Kubernetes.ListNodePools(c, r.Id.Data, o)
	})
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(pools))
	for _, np := range pools {
		npTags := make([]any, len(np.Tags))
		for i, t := range np.Tags {
			npTags[i] = t
		}

		labels := map[string]any{}
		for k, v := range np.Labels {
			labels[k] = v
		}

		taints := make([]any, len(np.Taints))
		for i, t := range np.Taints {
			taints[i] = map[string]any{
				"key":    t.Key,
				"value":  t.Value,
				"effect": t.Effect,
			}
		}

		nodeTaints, err := kubernetesNodePoolTaints(r.MqlRuntime, r.Id.Data, np)
		if err != nil {
			return nil, err
		}

		res, err := CreateResource(r.MqlRuntime, "digitalocean.kubernetes.nodePool", map[string]*llx.RawData{
			"id":               llx.StringData(np.ID),
			"clusterId":        llx.StringData(r.Id.Data),
			"name":             llx.StringData(np.Name),
			"size":             llx.StringData(np.Size),
			"count":            llx.IntData(int64(np.Count)),
			"autoScale":        llx.BoolData(np.AutoScale),
			"minNodes":         llx.IntData(int64(np.MinNodes)),
			"maxNodes":         llx.IntData(int64(np.MaxNodes)),
			"tags":             llx.ArrayData(npTags, types.String),
			"labels":           llx.DictData(labels),
			"taints":           llx.ArrayData(taints, types.Dict),
			"nodeTaints":       llx.ArrayData(nodeTaints, types.Resource("digitalocean.kubernetes.nodePool.taint")),
			"gpuPartitionMode": stringOrNull(np.GPUPartitionMode),
			"spotReclaimedAt":  llx.TimeDataPtr(np.SpotReclaimedAt),
		})
		if err != nil {
			return nil, err
		}
		// Cache the godo nodes so the typed nodes() accessor can build
		// digitalocean.kubernetes.node resources without a refetch.
		res.(*mqlDigitaloceanKubernetesNodePool).cacheNodes = np.Nodes
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDigitaloceanKubernetesNodePool) id() (string, error) {
	return "digitalocean.kubernetes.nodePool/" + r.ClusterId.Data + "/" + r.Id.Data, nil
}

type mqlDigitaloceanKubernetesNodePoolInternal struct {
	// cacheNodes holds the godo nodes embedded in the node-pool list response
	// so the typed nodes() accessor can build resources without a refetch.
	cacheNodes []*godo.KubernetesNode
}

func (r *mqlDigitaloceanKubernetesNodePool) nodes() ([]any, error) {
	out := make([]any, 0, len(r.cacheNodes))
	for _, n := range r.cacheNodes {
		if n == nil {
			continue
		}
		status, statusMessage := "", ""
		if n.Status != nil {
			status = n.Status.State
			statusMessage = n.Status.Message
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.kubernetes.node", map[string]*llx.RawData{
			"id":            llx.StringData(n.ID),
			"name":          llx.StringData(n.Name),
			"status":        llx.StringData(status),
			"statusMessage": llx.StringData(statusMessage),
			"createdAt":     llx.TimeData(n.CreatedAt),
			"updatedAt":     llx.TimeData(n.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlDigitaloceanKubernetesNode).cacheDropletID = n.DropletID
		out = append(out, res)
	}
	return out, nil
}

type mqlDigitaloceanKubernetesNodeInternal struct {
	// cacheDropletID holds the backing droplet's ID (as the API returns it,
	// a numeric string) so the typed droplet() accessor can resolve it.
	cacheDropletID string
}

func (r *mqlDigitaloceanKubernetesNode) id() (string, error) {
	return "digitalocean.kubernetes.node/" + r.Id.Data, nil
}

// --- Container Registry ---

func initDigitaloceanRegistry(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	conn := runtime.Connection.(*connection.DigitaloceanConnection)
	reg, _, err := conn.Client().Registry.Get(context.Background())
	if err != nil {
		// 404 means the account simply has no container registry —
		// return an empty sentinel so the resource remains usable for
		// audits that branch on `registry.name == ""`. Other errors
		// (5xx, auth) propagate so the user sees the failure instead
		// of a silently empty registry.
		if !isDoNotFound(err) {
			return nil, nil, err
		}
		args["name"] = llx.StringData("")
		args["storageUsageBytes"] = llx.IntData(0)
		args["storageUsageBytesUpdatedAt"] = llx.TimeDataPtr(nil)
		args["region"] = llx.StringData("")
		// Null rather than the zero time: an account with no registry has
		// no creation date, and reporting 1 January year 1 as a real one
		// would be an invented value.
		args["createdAt"] = llx.TimeDataPtr(nil)
		args["subscriptionTier"] = llx.StringData("")
		args["subscription"] = llx.DictData(map[string]any{})
		return args, nil, nil
	}
	if reg == nil {
		return nil, nil, errors.New("the DigitalOcean API returned no container registry")
	}

	tier, subDict := registrySubscription(conn.Client())
	maps.Copy(args, registryArgs(reg, tier, subDict))
	return args, nil, nil
}

// id keys a registry by name so an account holding several of them does
// not collapse them onto one cache entry.
//
// The empty sentinel the init returns for an account with no registry
// keeps the bare kind as its key, because resourceID refuses to build one
// from an empty name.
func (r *mqlDigitaloceanRegistry) id() (string, error) {
	if r.Name.Data == "" {
		return "digitalocean.registry", nil
	}
	return resourceID("digitalocean.registry", r.Name.Data)
}

func (r *mqlDigitaloceanRegistry) repositories() ([]any, error) {
	if r.Name.Data == "" {
		return []any{}, nil
	}
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()
	return listRegistryRepositories(r.MqlRuntime, client, r.Name.Data)
}

func (r *mqlDigitaloceanRegistry) garbageCollections() ([]any, error) {
	if r.Name.Data == "" {
		return []any{}, nil
	}
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	gcs, err := paginate(context.Background(), func(c context.Context, o *godo.ListOptions) ([]*godo.GarbageCollection, *godo.Response, error) {
		return client.Registry.ListGarbageCollections(c, r.Name.Data, o)
	})
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(gcs))
	for _, gc := range gcs {
		res, err := CreateResource(r.MqlRuntime, "digitalocean.registry.garbageCollection", map[string]*llx.RawData{
			"uuid":         llx.StringData(gc.UUID),
			"registryName": llx.StringData(gc.RegistryName),
			"status":       llx.StringData(gc.Status),
			"type":         llx.StringData(string(gc.Type)),
			"createdAt":    llx.TimeData(gc.CreatedAt),
			"updatedAt":    llx.TimeData(gc.UpdatedAt),
			"blobsDeleted": llx.IntData(int64(gc.BlobsDeleted)),
			"freedBytes":   llx.IntData(int64(gc.FreedBytes)),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDigitaloceanRegistryGarbageCollection) id() (string, error) {
	return "digitalocean.registry.garbageCollection/" + r.Uuid.Data, nil
}

func listRegistryRepositories(runtime *plugin.Runtime, client *godo.Client, regName string) ([]any, error) {
	var all []any
	opt := &godo.TokenListOptions{PerPage: 200}
	for {
		repos, resp, err := client.Registry.ListRepositoriesV2(context.Background(), regName, opt)
		if err != nil {
			return nil, err
		}
		for _, repo := range repos {
			mqlRepo, err := CreateResource(runtime, "digitalocean.registry.repository", map[string]*llx.RawData{
				"registryName":  llx.StringData(repo.RegistryName),
				"name":          llx.StringData(repo.Name),
				"tagCount":      llx.IntData(int64(repo.TagCount)),
				"manifestCount": llx.IntData(int64(repo.ManifestCount)),
			})
			if err != nil {
				return nil, err
			}
			if repo.LatestManifest != nil {
				mqlRepo.(*mqlDigitaloceanRegistryRepository).cacheLatestManifest = repo.LatestManifest
			}
			all = append(all, mqlRepo)
		}
		if resp == nil || resp.Links == nil {
			break
		}
		nextPage, err := resp.Links.NextPageToken()
		if err != nil || nextPage == "" {
			break
		}
		opt.Token = nextPage
	}
	return all, nil
}

// registryRepositories lists the repositories of every registry on the
// account.
//
// It walks the registries listing rather than the legacy single-registry
// endpoint, which names only the default registry: reading that one alone
// drops every repository held in any other registry, and the account-wide
// list would then disagree with `registries { repositories }`.
func (r *mqlDigitalocean) registryRepositories() ([]any, error) {
	regs := r.GetRegistries()
	if regs.Error != nil {
		return nil, regs.Error
	}
	all := []any{}
	for _, reg := range regs.Data {
		mreg, ok := reg.(*mqlDigitaloceanRegistry)
		if !ok {
			continue
		}
		repos := mreg.GetRepositories()
		if repos.Error != nil {
			return nil, repos.Error
		}
		all = append(all, repos.Data...)
	}
	return all, nil
}

func (r *mqlDigitaloceanRegistryRepository) id() (string, error) {
	return "digitalocean.registry.repository/" + r.RegistryName.Data + "/" + r.Name.Data, nil
}

type mqlDigitaloceanRegistryRepositoryInternal struct {
	cacheLatestManifest *godo.RepositoryManifest
}

func (r *mqlDigitaloceanRegistryRepository) tags() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	tags, err := paginate(context.Background(), func(c context.Context, o *godo.ListOptions) ([]*godo.RepositoryTag, *godo.Response, error) {
		return client.Registry.ListRepositoryTags(c, r.RegistryName.Data, r.Name.Data, o)
	})
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(tags))
	for _, t := range tags {
		res, err := CreateResource(r.MqlRuntime, "digitalocean.registry.repository.tag", map[string]*llx.RawData{
			"registryName":        llx.StringData(t.RegistryName),
			"repository":          llx.StringData(t.Repository),
			"tag":                 llx.StringData(t.Tag),
			"manifestDigest":      llx.StringData(t.ManifestDigest),
			"compressedSizeBytes": llx.IntData(int64(t.CompressedSizeBytes)),
			"sizeBytes":           llx.IntData(int64(t.SizeBytes)),
			"updatedAt":           llx.TimeData(t.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDigitaloceanRegistryRepository) manifests() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	manifests, err := paginate(context.Background(), func(c context.Context, o *godo.ListOptions) ([]*godo.RepositoryManifest, *godo.Response, error) {
		return client.Registry.ListRepositoryManifests(c, r.RegistryName.Data, r.Name.Data, o)
	})
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(manifests))
	for _, m := range manifests {
		res, err := newManifestResource(r.MqlRuntime, m)
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDigitaloceanRegistryRepository) latestManifest() (*mqlDigitaloceanRegistryRepositoryManifest, error) {
	if r.cacheLatestManifest == nil {
		r.LatestManifest.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := newManifestResource(r.MqlRuntime, r.cacheLatestManifest)
	if err != nil {
		return nil, err
	}
	return res.(*mqlDigitaloceanRegistryRepositoryManifest), nil
}

func newManifestResource(runtime *plugin.Runtime, m *godo.RepositoryManifest) (plugin.Resource, error) {
	blobs := make([]any, 0, len(m.Blobs))
	for _, b := range m.Blobs {
		if b == nil {
			continue
		}
		blobs = append(blobs, map[string]any{
			"digest":              b.Digest,
			"compressedSizeBytes": int64(b.CompressedSizeBytes),
		})
	}
	tags := make([]any, 0, len(m.Tags))
	for _, t := range m.Tags {
		tags = append(tags, t)
	}
	return CreateResource(runtime, "digitalocean.registry.repository.manifest", map[string]*llx.RawData{
		"registryName":        llx.StringData(m.RegistryName),
		"repository":          llx.StringData(m.Repository),
		"digest":              llx.StringData(m.Digest),
		"compressedSizeBytes": llx.IntData(int64(m.CompressedSizeBytes)),
		"sizeBytes":           llx.IntData(int64(m.SizeBytes)),
		"updatedAt":           llx.TimeData(m.UpdatedAt),
		"tags":                llx.ArrayData(tags, types.String),
		"blobs":               llx.ArrayData(blobs, types.Dict),
	})
}

func (r *mqlDigitaloceanRegistryRepositoryTag) id() (string, error) {
	return "digitalocean.registry.repository.tag/" + r.RegistryName.Data + "/" + r.Repository.Data + ":" + r.Tag.Data, nil
}

func (r *mqlDigitaloceanRegistryRepositoryManifest) id() (string, error) {
	return "digitalocean.registry.repository.manifest/" + r.RegistryName.Data + "/" + r.Repository.Data + "@" + r.Digest.Data, nil
}

// --- Reserved IPs ---

func (r *mqlDigitalocean) reservedIPs() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	ips, err := paginate(context.Background(), client.ReservedIPs.List)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(ips))
	for _, ip := range ips {
		regionSlug := ""
		if ip.Region != nil {
			regionSlug = ip.Region.Slug
		}
		dropletId := int64(0)
		if ip.Droplet != nil {
			dropletId = int64(ip.Droplet.ID)
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.reservedIp", map[string]*llx.RawData{
			"ip":        llx.StringData(ip.IP),
			"region":    llx.StringData(regionSlug),
			"projectId": llx.StringData(ip.ProjectID),
			"locked":    llx.BoolData(ip.Locked),
			"dropletId": llx.IntData(dropletId),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDigitaloceanReservedIp) id() (string, error) {
	return "digitalocean.reservedIp/" + r.Ip.Data, nil
}

// --- App Platform ---

func (r *mqlDigitalocean) apps() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()
	filter, err := newObjectFilter(conn)
	if err != nil {
		return nil, err
	}

	apps, err := paginate(context.Background(), client.Apps.List)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(apps))
	for _, app := range apps {
		if app == nil || filter.skipApp(app) {
			continue
		}
		res, err := newMqlApp(r.MqlRuntime, app)
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

// newMqlApp builds an app resource from a godo App. The account lister and
// initDigitaloceanApp both go through it, so an app scanned as its own asset
// carries the same fields as one listed from the account.
func newMqlApp(runtime *plugin.Runtime, app *godo.App) (*mqlDigitaloceanApp, error) {
	status := ""
	if !app.LastDeploymentActiveAt.IsZero() {
		status = "active"
	}
	if app.InProgressDeployment != nil {
		status = "deploying"
	}

	spec := map[string]any{}
	if app.Spec != nil {
		spec["name"] = app.Spec.Name
		svcNames := make([]any, len(app.Spec.Services))
		for i, s := range app.Spec.Services {
			svcNames[i] = s.Name
		}
		spec["services"] = svcNames
		workerNames := make([]any, len(app.Spec.Workers))
		for i, w := range app.Spec.Workers {
			workerNames[i] = w.Name
		}
		spec["workers"] = workerNames
		jobNames := make([]any, len(app.Spec.Jobs))
		for i, j := range app.Spec.Jobs {
			jobNames[i] = j.Name
		}
		spec["jobs"] = jobNames
		staticNames := make([]any, len(app.Spec.StaticSites))
		for i, s := range app.Spec.StaticSites {
			staticNames[i] = s.Name
		}
		spec["staticSites"] = staticNames
		fnNames := make([]any, len(app.Spec.Functions))
		for i, f := range app.Spec.Functions {
			fnNames[i] = f.Name
		}
		spec["functions"] = fnNames
	}

	name := ""
	if app.Spec != nil {
		name = app.Spec.Name
	}

	region := ""
	if app.Region != nil {
		region = app.Region.Slug
	}

	activeDeploymentId := ""
	if app.ActiveDeployment != nil {
		activeDeploymentId = app.ActiveDeployment.ID
	}

	secureHeaderKey, secureHeaderValue, secureHeaderRemoved := appSecureHeader(app.Spec)
	settings := appSpecSettings(app.Spec)

	domains := make([]any, 0, len(app.Domains))
	for _, d := range app.Domains {
		// godo hands back a slice of pointers; a nil entry would panic
		// the provider and take down the whole scan.
		if d == nil {
			continue
		}
		domainName := ""
		minimumTLSVersion := ""
		if d.Spec != nil {
			domainName = d.Spec.Domain
			minimumTLSVersion = d.Spec.MinimumTLSVersion
		}
		domains = append(domains, map[string]any{
			"id":                   d.ID,
			"name":                 domainName,
			"phase":                string(d.Phase),
			"certificateExpiresAt": formatDoTime(d.CertificateExpiresAt),
			// Empty when the app leaves the domain at the App Platform
			// default rather than pinning a floor.
			"minimumTlsVersion": minimumTLSVersion,
		})
	}

	vpcID := ""
	vpcEgressIps := []any{}
	if app.VPC != nil {
		vpcID = app.VPC.ID
		for _, e := range app.VPC.EgressIPs {
			if e != nil && e.IP != "" {
				vpcEgressIps = append(vpcEgressIps, e.IP)
			}
		}
	}

	buildpackStackId := ""
	var buildpacks []*godo.Buildpack
	if app.BuildConfig != nil && app.BuildConfig.CNBVersioning != nil {
		buildpackStackId = app.BuildConfig.CNBVersioning.StackID
		buildpacks = app.BuildConfig.CNBVersioning.Buildpacks
	}

	res, err := CreateResource(runtime, "digitalocean.app", map[string]*llx.RawData{
		"id":                     llx.StringData(app.ID),
		"name":                   llx.StringData(name),
		"liveUrl":                llx.StringData(app.LiveURL),
		"createdAt":              llx.TimeData(app.CreatedAt),
		"updatedAt":              llx.TimeData(app.UpdatedAt),
		"activeDeploymentStatus": llx.StringData(status),

		"lastDeploymentCreatedAt": llx.TimeDataPtr(timePtr(app.LastDeploymentCreatedAt)),
		"lastDeploymentActiveAt":  llx.TimeDataPtr(timePtr(app.LastDeploymentActiveAt)),
		"ownerUuid":               llx.StringData(app.OwnerUUID),

		"spec":               llx.DictData(spec),
		"region":             llx.StringData(region),
		"tierSlug":           llx.StringData(app.TierSlug),
		"defaultIngress":     llx.StringData(app.DefaultIngress),
		"liveDomain":         llx.StringData(app.LiveDomain),
		"projectId":          llx.StringData(app.ProjectID),
		"activeDeploymentId": llx.StringData(activeDeploymentId),
		"domains":            llx.ArrayData(domains, types.Dict),

		"enhancedThreatControlEnabled": llx.BoolData(app.Spec != nil && app.Spec.EnhancedThreatControlEnabled),
		"secureHeaderKey":              llx.StringData(secureHeaderKey),
		"secureHeaderValue":            llx.StringData(secureHeaderValue),
		"secureHeaderRemoved":          llx.BoolData(secureHeaderRemoved),
		"corsPolicies":                 llx.ArrayData(appCorsPolicies(app.Spec), types.Dict),
		"envVars":                      llx.ArrayData(appEnvVars(app.Spec), types.Dict),
		"egressType":                   stringOrNull(settings.egressType),
		"maintenanceEnabled":           llx.BoolData(settings.maintenanceEnabled),
		"maintenanceArchived":          llx.BoolData(settings.maintenanceArchived),
		"disableEdgeCache":             llx.BoolData(settings.disableEdgeCache),
		"disableEmailObfuscation":      llx.BoolData(settings.disableEmailObfuscation),
		"features":                     llx.ArrayData(settings.features, types.String),

		"liveUrlBase":      llx.StringData(app.LiveURLBase),
		"vpcEgressIps":     llx.ArrayData(vpcEgressIps, types.String),
		"buildpackStackId": llx.StringData(buildpackStackId),
	})
	if err != nil {
		return nil, err
	}
	mqlApp := res.(*mqlDigitaloceanApp)
	mqlApp.cacheSpec = app.Spec
	mqlApp.cacheVpcID = vpcID
	mqlApp.cacheDedicatedIps = app.DedicatedIps
	mqlApp.cacheBuildpacks = buildpacks
	mqlApp.cachePinnedDeployment = app.PinnedDeployment
	mqlApp.cacheInProgressDeployment = app.InProgressDeployment
	mqlApp.cacheDomains = app.Domains
	return mqlApp, nil
}

func (r *mqlDigitaloceanApp) id() (string, error) {
	return "digitalocean.app/" + r.Id.Data, nil
}

// initDigitaloceanApp resolves a single App Platform app, selected by an
// explicit id argument or, on a connection scoped to a discovered
// digitalocean-app asset, by the id discovery stamped on the connection
// options.
func initDigitaloceanApp(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	conn := runtime.Connection.(*connection.DigitaloceanConnection)
	id := stringArg(args, "id")
	if id == "" {
		id = conn.Conf.Options[connection.OptionApp]
	}
	if id == "" {
		return nil, nil, errors.New("digitalocean.app requires an id or a connected digitalocean-app asset")
	}
	app, _, err := conn.Client().Apps.Get(context.Background(), id)
	if err != nil {
		return nil, nil, err
	}
	// A 200 with an empty body decodes to a nil app and a nil error. Handing
	// that on as a typed nil panics the runtime when it reads the id.
	if app == nil {
		return nil, nil, fmt.Errorf("digitalocean.app with id %q not found", id)
	}
	res, err := newMqlApp(runtime, app)
	if err != nil {
		return nil, nil, err
	}
	return nil, res, nil
}

// --- Monitoring Alert Policies ---

func (r *mqlDigitalocean) alertPolicies() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	policies, err := paginate(context.Background(), client.Monitoring.ListAlertPolicies)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(policies))
	for _, p := range policies {
		entities := make([]any, len(p.Entities))
		for i, e := range p.Entities {
			entities[i] = e
		}
		pTags := make([]any, len(p.Tags))
		for i, t := range p.Tags {
			pTags[i] = t
		}

		emails := make([]any, 0)
		if p.Alerts.Email != nil {
			for _, e := range p.Alerts.Email {
				emails = append(emails, e)
			}
		}
		slacks := alertSlackTargets(p.Alerts.Slack)

		res, err := CreateResource(r.MqlRuntime, "digitalocean.alertPolicy", map[string]*llx.RawData{
			"uuid":        llx.StringData(p.UUID),
			"type":        llx.StringData(p.Type),
			"description": llx.StringData(p.Description),
			"compare":     llx.StringData(string(p.Compare)),
			"value":       llx.FloatData(float64(p.Value)),
			"window":      llx.StringData(p.Window),
			"enabled":     llx.BoolData(p.Enabled),
			"entities":    llx.ArrayData(entities, types.String),
			"tags":        llx.ArrayData(pTags, types.String),
			"alertEmails": llx.ArrayData(emails, types.String),
			"alertSlack":  llx.ArrayData(slacks, types.Dict),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

// alertSlackTargets lists the Slack destinations of an alert policy.
//
// The incoming webhook URL is a bearer credential: anyone holding it can post
// to the channel. Only the channel is reported.
func alertSlackTargets(slack []godo.SlackDetails) []any {
	out := make([]any, 0, len(slack))
	for _, s := range slack {
		out = append(out, map[string]any{
			"channel": s.Channel,
		})
	}
	return out
}

func (r *mqlDigitaloceanAlertPolicy) id() (string, error) {
	return "digitalocean.alertPolicy/" + r.Uuid.Data, nil
}

// --- Uptime Checks ---

func (r *mqlDigitalocean) uptimeChecks() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	checks, err := paginate(context.Background(), client.UptimeChecks.List)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(checks))
	for _, c := range checks {
		regions := make([]any, len(c.Regions))
		for i, r := range c.Regions {
			regions[i] = r
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.uptimeCheck", map[string]*llx.RawData{
			"id":      llx.StringData(c.ID),
			"name":    llx.StringData(c.Name),
			"type":    llx.StringData(c.Type),
			"target":  llx.StringData(c.Target),
			"regions": llx.ArrayData(regions, types.String),
			"enabled": llx.BoolData(c.Enabled),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDigitaloceanUptimeCheck) id() (string, error) {
	return "digitalocean.uptimeCheck/" + r.Id.Data, nil
}

// --- CDN ---

func (r *mqlDigitalocean) cdnEndpoints() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	var all []any
	opt := &godo.ListOptions{PerPage: 200}
	for {
		cdns, resp, err := client.CDNs.List(context.Background(), opt)
		if err != nil {
			return nil, err
		}
		for _, c := range cdns {
			res, err := CreateResource(r.MqlRuntime, "digitalocean.cdn", map[string]*llx.RawData{
				"id":            llx.StringData(c.ID),
				"origin":        llx.StringData(c.Origin),
				"endpoint":      llx.StringData(c.Endpoint),
				"ttl":           llx.IntData(int64(c.TTL)),
				"certificateId": llx.StringData(c.CertificateID),
				"customDomain":  llx.StringData(c.CustomDomain),
				"createdAt":     llx.TimeData(c.CreatedAt),
			})
			if err != nil {
				return nil, err
			}
			all = append(all, res)
		}
		if resp.Links == nil || resp.Links.IsLastPage() {
			break
		}
		page, err := resp.Links.CurrentPage()
		if err != nil {
			return nil, err
		}
		opt.Page = page + 1
	}
	return all, nil
}

func (r *mqlDigitaloceanCdn) id() (string, error) {
	return "digitalocean.cdn/" + r.Id.Data, nil
}

// --- Tags ---

func (r *mqlDigitalocean) tags() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	tags, err := paginate(context.Background(), client.Tags.List)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(tags))
	for _, t := range tags {
		count := 0
		if t.Resources != nil {
			count = t.Resources.Count
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.tag", map[string]*llx.RawData{
			"name":          llx.StringData(t.Name),
			"resourceCount": llx.IntData(int64(count)),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDigitaloceanTag) id() (string, error) {
	return "digitalocean.tag/" + r.Name.Data, nil
}

// --- Spaces Keys ---

func (r *mqlDigitalocean) spacesKeys() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	// Walked through paginate rather than a hand-rolled loop: the previous
	// loop read resp.Links without first checking resp, and godo returns a
	// nil response alongside a nil error on some paths, which panics the
	// provider and takes down the whole scan.
	keys, err := paginate(context.Background(), client.SpacesKeys.List)
	if err != nil {
		// The Spaces Keys API 404s when Spaces is not enabled on the
		// account; tolerate that, but surface real failures (denied reads,
		// rate limits, network) instead of masking them as "no keys".
		if isDoNotFound(err) {
			return []any{}, nil
		}
		return nil, err
	}

	all := make([]any, 0, len(keys))
	for _, k := range keys {
		if k == nil {
			continue
		}
		grants := make([]any, 0, len(k.Grants))
		for _, g := range k.Grants {
			if g == nil {
				continue
			}
			grants = append(grants, map[string]any{
				"bucket":     g.Bucket,
				"permission": string(g.Permission),
			})
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.spacesKey", map[string]*llx.RawData{
			"name":      llx.StringData(k.Name),
			"accessKey": llx.StringData(k.AccessKey),
			"grants":    llx.ArrayData(grants, types.Dict),
			"createdAt": llx.TimeDataPtr(parseDoTime(k.CreatedAt)),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDigitaloceanSpacesKey) id() (string, error) {
	return "digitalocean.spacesKey/" + r.AccessKey.Data, nil
}
