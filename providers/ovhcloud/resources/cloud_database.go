// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// databaseRecord is GET /cloud/project/{serviceName}/database/service/{clusterId}.
type databaseRecord struct {
	ID                 string                  `json:"id"`
	Engine             string                  `json:"engine"`
	Description        string                  `json:"description"`
	Status             string                  `json:"status"`
	Plan               string                  `json:"plan"`
	Flavor             string                  `json:"flavor"`
	Version            string                  `json:"version"`
	Category           string                  `json:"category"`
	NetworkType        string                  `json:"networkType"`
	NetworkID          string                  `json:"networkId"`
	SubnetID           string                  `json:"subnetId"`
	IPRestrictions     []databaseIPRestriction `json:"ipRestrictions"`
	Backups            *databaseBackups        `json:"backups"`
	BackupTime         string                  `json:"backupTime"`
	DeletionProtection *bool                   `json:"deletionProtection"`
	MaintenanceTime    string                  `json:"maintenanceTime"`
	Nodes              []databaseNode          `json:"nodes"`
	Endpoints          []databaseEndpoint      `json:"endpoints"`
	CreatedAt          ovhTime                 `json:"createdAt"`
}

type databaseIPRestriction struct {
	IP          string `json:"ip"`
	Description string `json:"description"`
	Status      string `json:"status"`
}

type databaseBackups struct {
	Time          string   `json:"time"`
	RetentionDays *int64   `json:"retentionDays"`
	Regions       []string `json:"regions"`
	Pitr          ovhTime  `json:"pitr"`
}

type databaseNode struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Flavor           string `json:"flavor"`
	Region           string `json:"region"`
	AvailabilityZone string `json:"availabilityZone"`
	Role             string `json:"role"`
	Status           string `json:"status"`
}

// databaseEndpoint keeps the endpoint fields that describe exposure. The
// `uri` and `path` the API also returns are left out: a URI can embed a
// username.
type databaseEndpoint struct {
	Component string `json:"component"`
	Domain    string `json:"domain"`
	Port      *int64 `json:"port"`
	Scheme    string `json:"scheme"`
	SSL       bool   `json:"ssl"`
	SSLMode   string `json:"sslMode"`
}

type mqlOvhcloudCloudProjectDatabaseInternal struct {
	projectID string
	networkID string
	ipList    []databaseIPRestriction

	engineLock     sync.Mutex
	engineSettings *databaseEngineRecord
	// userIndex maps the users of the service by username.
	userIndex lazyIndex[any]
	// userIDIndex maps the users of the service by identifier.
	userIDIndex lazyIndex[any]
	// logicalDatabaseIndex maps the databases of the service by identifier.
	logicalDatabaseIndex lazyIndex[any]
}

func (r *mqlOvhcloudCloudProject) databases() ([]any, error) {
	var ids []string
	if err := apiGet(r.MqlRuntime, r.basePath()+"/database/service", "publicCloudProject:apiovh:database/service/get", &ids); err != nil {
		return nil, err
	}
	projectID := r.Id.Data
	return fetchEach(r.MqlRuntime, ids, func(runtime *plugin.Runtime, id string) (plugin.Resource, error) {
		var rec databaseRecord
		if err := apiGet(runtime, "/cloud/project/"+esc(projectID)+"/database/service/"+esc(id), "publicCloudProject:apiovh:database/service/get", &rec); err != nil {
			return nil, err
		}
		return newDatabase(runtime, projectID, rec)
	})
}

func newDatabase(runtime *plugin.Runtime, projectID string, rec databaseRecord) (*mqlOvhcloudCloudProjectDatabase, error) {
	ips, err := toDictList(rec.IPRestrictions)
	if err != nil {
		return nil, err
	}
	nodes, err := toDictList(rec.Nodes)
	if err != nil {
		return nil, err
	}
	endpoints, err := toDictList(rec.Endpoints)
	if err != nil {
		return nil, err
	}

	backupTime := rec.BackupTime
	var retention *int64
	regions := []string{}
	var pitr ovhTime
	if rec.Backups != nil {
		if rec.Backups.Time != "" {
			backupTime = rec.Backups.Time
		}
		retention = rec.Backups.RetentionDays
		regions = rec.Backups.Regions
		pitr = rec.Backups.Pitr
	}

	d, err := newResource[*mqlOvhcloudCloudProjectDatabase](runtime, ResourceOvhcloudCloudProjectDatabase, map[string]*llx.RawData{
		"__id":                  llx.StringData("database/" + projectID + "/" + rec.ID),
		"id":                    llx.StringData(rec.ID),
		"engine":                llx.StringData(rec.Engine),
		"description":           llx.StringData(rec.Description),
		"status":                llx.StringData(rec.Status),
		"plan":                  llx.StringData(rec.Plan),
		"flavor":                llx.StringData(rec.Flavor),
		"version":               llx.StringData(rec.Version),
		"category":              llx.StringData(rec.Category),
		"networkType":           llx.StringData(rec.NetworkType),
		"subnetId":              llx.StringData(rec.SubnetID),
		"allowedIpRanges":       llx.ArrayData(ips, types.Dict),
		"backupTime":            llx.StringData(backupTime),
		"backupRetentionDays":   llx.IntDataPtr(retention),
		"backupRegions":         llx.ArrayData(strSlice(regions), types.String),
		"pointInTimeRecoveryAt": pitr.data(),
		"deletionProtection":    llx.BoolDataPtr(rec.DeletionProtection),
		"maintenanceTime":       llx.StringData(rec.MaintenanceTime),
		"nodes":                 llx.ArrayData(nodes, types.Dict),
		"endpoints":             llx.ArrayData(endpoints, types.Dict),
		"createdAt":             rec.CreatedAt.data(),
	})
	if err != nil {
		return nil, err
	}
	d.projectID = projectID
	d.networkID = rec.NetworkID
	d.ipList = rec.IPRestrictions
	return d, nil
}

func (r *mqlOvhcloudCloudProjectDatabase) privateNetwork() (*mqlOvhcloudCloudProjectPrivateNetwork, error) {
	n, err := privateNetworkByID(r.MqlRuntime, r.projectID, r.networkID)
	if err != nil {
		return nil, err
	}
	if n == nil {
		setNull(&r.PrivateNetwork)
	}
	return n, nil
}

func (r *mqlOvhcloudCloudProjectDatabase) allowsAnyIp() (bool, error) {
	return databaseAllowsAnyIP(r.ipList), nil
}

// databaseAllowsAnyIP reports whether one of the IP restrictions admits
// every address.
func databaseAllowsAnyIP(restrictions []databaseIPRestriction) bool {
	for _, r := range restrictions {
		if isAnyAddress(r.IP) {
			return true
		}
	}
	return false
}

// databaseUserRecord is GET /cloud/project/{serviceName}/database/{engine}/{clusterId}/user/{userId}.
// The engines answer with different models (service.User, service.UserWithRoles,
// redis.User, opensearch.User, m3db.User); this is their union. None of them
// holds the password on a read: the API returns it only when a user is created
// or its credentials are reset.
type databaseUserRecord struct {
	ID         string            `json:"id"`
	Username   string            `json:"username"`
	Status     string            `json:"status"`
	CreatedAt  ovhTime           `json:"createdAt"`
	Roles      []string          `json:"roles"`
	Group      *string           `json:"group"`
	Categories []string          `json:"categories"`
	Commands   []string          `json:"commands"`
	Keys       []string          `json:"keys"`
	Channels   []string          `json:"channels"`
	ACLs       []databaseUserACL `json:"acls"`
}

type databaseUserACL struct {
	Pattern    string `json:"pattern"`
	Permission string `json:"permission"`
}

// The per-engine routes below /database/{engine}/{clusterId} are not uniform.
// These engines have no `user` route.
var databaseEnginesWithoutUsers = map[string]bool{
	"kafkaMirrorMaker": true,
	"m3aggregator":     true,
}

// These engines have no `advancedConfiguration` route.
var databaseEnginesWithoutAdvancedConfiguration = map[string]bool{
	"clickhouse":       true,
	"kafkaMirrorMaker": true,
	"m3aggregator":     true,
	"mongodb":          true,
}

// enginePath is the engine-specific route of the service and the prefix of
// the IAM actions its sub-routes need.
func (r *mqlOvhcloudCloudProjectDatabase) enginePath() (path, action string) {
	engine := r.Engine.Data
	return "/cloud/project/" + esc(r.projectID) + "/database/" + esc(engine) + "/" + esc(r.Id.Data),
		"publicCloudProject:apiovh:database/" + engine
}

func (r *mqlOvhcloudCloudProjectDatabase) users() ([]any, error) {
	if r.Engine.Data == "" || databaseEnginesWithoutUsers[r.Engine.Data] {
		return []any{}, nil
	}
	base, action := r.enginePath()
	base += "/user"
	action += "/user/get"

	var ids []string
	if err := apiGet(r.MqlRuntime, base, action, &ids); err != nil {
		if isNotFoundErr(err) {
			// An engine without a user route.
			return []any{}, nil
		}
		return nil, err
	}
	return fetchEach(r.MqlRuntime, ids, func(runtime *plugin.Runtime, id string) (plugin.Resource, error) {
		var rec databaseUserRecord
		if err := apiGet(runtime, base+"/"+esc(id), action, &rec); err != nil {
			return nil, err
		}
		return newDatabaseUser(runtime, r, rec)
	})
}

// mqlOvhcloudCloudProjectDatabaseUserInternal holds the service the user
// belongs to, whose cached access rule lists answer `topicAcls` and
// `schemaRegistryAcls`.
type mqlOvhcloudCloudProjectDatabaseUserInternal struct {
	database *mqlOvhcloudCloudProjectDatabase
}

func newDatabaseUser(runtime *plugin.Runtime, db *mqlOvhcloudCloudProjectDatabase, rec databaseUserRecord) (plugin.Resource, error) {
	acls, err := toDictList(rec.ACLs)
	if err != nil {
		return nil, err
	}
	u, err := newResource[*mqlOvhcloudCloudProjectDatabaseUser](runtime, ResourceOvhcloudCloudProjectDatabaseUser, map[string]*llx.RawData{
		"__id":          llx.StringData(db.__id + "/user/" + rec.ID),
		"id":            llx.StringData(rec.ID),
		"username":      llx.StringData(rec.Username),
		"status":        llx.StringData(rec.Status),
		"createdAt":     rec.CreatedAt.data(),
		"roles":         llx.ArrayData(strSlice(rec.Roles), types.String),
		"group":         llx.StringDataPtr(rec.Group),
		"aclCategories": llx.ArrayData(strSlice(rec.Categories), types.String),
		"aclCommands":   llx.ArrayData(strSlice(rec.Commands), types.String),
		"aclKeys":       llx.ArrayData(strSlice(rec.Keys), types.String),
		"aclChannels":   llx.ArrayData(strSlice(rec.Channels), types.String),
		"indexAcls":     llx.ArrayData(acls, types.Dict),
	})
	if err != nil {
		return nil, err
	}
	u.database = db
	return u, nil
}

func (r *mqlOvhcloudCloudProjectDatabase) advancedConfiguration() (map[string]any, error) {
	if r.Engine.Data == "" || databaseEnginesWithoutAdvancedConfiguration[r.Engine.Data] {
		return map[string]any{}, nil
	}
	base, action := r.enginePath()

	var settings map[string]string
	if err := apiGet(r.MqlRuntime, base+"/advancedConfiguration", action+"/advancedConfiguration/get", &settings); err != nil {
		if isNotFoundErr(err) {
			// An engine without an advanced configuration route.
			return map[string]any{}, nil
		}
		return nil, err
	}
	return strMap(settings), nil
}

// databaseEngineRecord holds the fields that only the engine route of a
// service returns, GET /cloud/project/{serviceName}/database/{engine}/{clusterId}:
// `restApi` and `schemaRegistry` of cloud.project.database.kafka.Service and
// `aclsEnabled` of cloud.project.database.opensearch.Service.
type databaseEngineRecord struct {
	RestAPI        *bool `json:"restApi"`
	SchemaRegistry *bool `json:"schemaRegistry"`
	AclsEnabled    *bool `json:"aclsEnabled"`
}

const (
	databaseEngineKafka      = "kafka"
	databaseEngineOpensearch = "opensearch"
	databaseEnginePostgresql = "postgresql"
)

// engineRecord reads the engine route of the service once. Several fields
// share the answer.
func (r *mqlOvhcloudCloudProjectDatabase) engineRecord() (*databaseEngineRecord, error) {
	r.engineLock.Lock()
	defer r.engineLock.Unlock()
	if r.engineSettings != nil {
		return r.engineSettings, nil
	}
	base, action := r.enginePath()
	var rec databaseEngineRecord
	if err := apiGet(r.MqlRuntime, base, action+"/get", &rec); err != nil {
		return nil, err
	}
	r.engineSettings = &rec
	return r.engineSettings, nil
}

// engineFlag answers a boolean that only the engine route of one engine
// returns. It is null on every other engine, which is not asked, and when
// the answer leaves the value out.
func (r *mqlOvhcloudCloudProjectDatabase) engineFlag(field *plugin.TValue[bool], engine string, value func(*databaseEngineRecord) *bool) (bool, error) {
	if r.Engine.Data != engine {
		setNull(field)
		return false, nil
	}
	rec, err := r.engineRecord()
	if err != nil {
		return false, err
	}
	v := value(rec)
	if v == nil {
		setNull(field)
		return false, nil
	}
	return *v, nil
}

func (r *mqlOvhcloudCloudProjectDatabase) restApiEnabled() (bool, error) {
	return r.engineFlag(&r.RestApiEnabled, databaseEngineKafka, func(rec *databaseEngineRecord) *bool { return rec.RestAPI })
}

func (r *mqlOvhcloudCloudProjectDatabase) schemaRegistryEnabled() (bool, error) {
	return r.engineFlag(&r.SchemaRegistryEnabled, databaseEngineKafka, func(rec *databaseEngineRecord) *bool { return rec.SchemaRegistry })
}

func (r *mqlOvhcloudCloudProjectDatabase) aclsEnabled() (bool, error) {
	return r.engineFlag(&r.AclsEnabled, databaseEngineOpensearch, func(rec *databaseEngineRecord) *bool { return rec.AclsEnabled })
}

// kafkaTopicACLRecord is cloud.project.database.kafka.TopicAcl, GET
// /cloud/project/{serviceName}/database/kafka/{clusterId}/topicAcl/{aclId}.
type kafkaTopicACLRecord struct {
	ID         string `json:"id"`
	Topic      string `json:"topic"`
	Permission string `json:"permission"`
	Username   string `json:"username"`
}

// kafkaSchemaRegistryACLRecord is cloud.project.database.kafka.SchemaRegistryAcl,
// GET /cloud/project/{serviceName}/database/kafka/{clusterId}/schemaRegistryAcl/{aclId}.
type kafkaSchemaRegistryACLRecord struct {
	ID         string `json:"id"`
	Resource   string `json:"resource"`
	Permission string `json:"permission"`
	Username   string `json:"username"`
}

// The access rules hold the service they belong to, whose cached user list
// answers `user`.
type mqlOvhcloudCloudProjectDatabaseTopicAclInternal struct {
	database *mqlOvhcloudCloudProjectDatabase
}

type mqlOvhcloudCloudProjectDatabaseSchemaRegistryAclInternal struct {
	database *mqlOvhcloudCloudProjectDatabase
}

// kafkaACLs reads one of the two access rule lists of a Kafka service: the
// identifiers, then each rule. Other engines have neither route and are not
// asked.
func (r *mqlOvhcloudCloudProjectDatabase) kafkaACLs(route string, fetch func(runtime *plugin.Runtime, path, action string) (plugin.Resource, error)) ([]any, error) {
	if r.Engine.Data != databaseEngineKafka {
		return []any{}, nil
	}
	base, action := r.enginePath()
	base += "/" + route
	action += "/" + route + "/get"

	var ids []string
	if err := apiGet(r.MqlRuntime, base, action, &ids); err != nil {
		return nil, err
	}
	return fetchEach(r.MqlRuntime, ids, func(runtime *plugin.Runtime, id string) (plugin.Resource, error) {
		return fetch(runtime, base+"/"+esc(id), action)
	})
}

func (r *mqlOvhcloudCloudProjectDatabase) topicAcls() ([]any, error) {
	return r.kafkaACLs("topicAcl", func(runtime *plugin.Runtime, path, action string) (plugin.Resource, error) {
		var rec kafkaTopicACLRecord
		if err := apiGet(runtime, path, action, &rec); err != nil {
			return nil, err
		}
		acl, err := newResource[*mqlOvhcloudCloudProjectDatabaseTopicAcl](runtime, ResourceOvhcloudCloudProjectDatabaseTopicAcl, map[string]*llx.RawData{
			"__id":       llx.StringData(r.__id + "/topicAcl/" + rec.ID),
			"id":         llx.StringData(rec.ID),
			"topic":      llx.StringData(rec.Topic),
			"permission": llx.StringData(rec.Permission),
			"username":   llx.StringData(rec.Username),
		})
		if err != nil {
			return nil, err
		}
		acl.database = r
		return acl, nil
	})
}

func (r *mqlOvhcloudCloudProjectDatabase) schemaRegistryAcls() ([]any, error) {
	return r.kafkaACLs("schemaRegistryAcl", func(runtime *plugin.Runtime, path, action string) (plugin.Resource, error) {
		var rec kafkaSchemaRegistryACLRecord
		if err := apiGet(runtime, path, action, &rec); err != nil {
			return nil, err
		}
		acl, err := newResource[*mqlOvhcloudCloudProjectDatabaseSchemaRegistryAcl](runtime, ResourceOvhcloudCloudProjectDatabaseSchemaRegistryAcl, map[string]*llx.RawData{
			"__id":       llx.StringData(r.__id + "/schemaRegistryAcl/" + rec.ID),
			"id":         llx.StringData(rec.ID),
			"resource":   llx.StringData(rec.Resource),
			"permission": llx.StringData(rec.Permission),
			"username":   llx.StringData(rec.Username),
		})
		if err != nil {
			return nil, err
		}
		acl.database = r
		return acl, nil
	})
}

// userByName is the user of the service with the given username, from the
// cached user list, or nil when the name is empty or no user has it.
func (r *mqlOvhcloudCloudProjectDatabase) userByName(username string) (*mqlOvhcloudCloudProjectDatabaseUser, error) {
	if username == "" {
		return nil, nil
	}
	index, err := r.userIndex.get(func() (map[string]any, error) {
		users := r.GetUsers()
		if users.Error != nil {
			return nil, users.Error
		}
		return indexBy(users.Data, func(x any) string { return x.(*mqlOvhcloudCloudProjectDatabaseUser).Username.Data }), nil
	})
	if err != nil {
		return nil, err
	}
	if u, ok := index[username]; ok {
		return u.(*mqlOvhcloudCloudProjectDatabaseUser), nil
	}
	return nil, nil
}

func (r *mqlOvhcloudCloudProjectDatabaseTopicAcl) user() (*mqlOvhcloudCloudProjectDatabaseUser, error) {
	if r.database == nil {
		setNull(&r.User)
		return nil, nil
	}
	u, err := r.database.userByName(r.Username.Data)
	if err != nil {
		return nil, err
	}
	if u == nil {
		setNull(&r.User)
	}
	return u, nil
}

func (r *mqlOvhcloudCloudProjectDatabaseSchemaRegistryAcl) user() (*mqlOvhcloudCloudProjectDatabaseUser, error) {
	if r.database == nil {
		setNull(&r.User)
		return nil, nil
	}
	u, err := r.database.userByName(r.Username.Data)
	if err != nil {
		return nil, err
	}
	if u == nil {
		setNull(&r.User)
	}
	return u, nil
}

// aclsNaming returns the rules of a cached access rule list whose username
// equals the given one. An empty username matches nothing.
func aclsNaming(rules *plugin.TValue[[]any], username string, usernameOf func(any) string) ([]any, error) {
	if rules.Error != nil {
		return nil, rules.Error
	}
	res := []any{}
	if username == "" {
		return res, nil
	}
	for _, x := range rules.Data {
		if usernameOf(x) == username {
			res = append(res, x)
		}
	}
	return res, nil
}

func (r *mqlOvhcloudCloudProjectDatabaseUser) topicAcls() ([]any, error) {
	if r.database == nil {
		return nil, errors.New("ovhcloud: database user " + r.Id.Data + " has no service to read its topic access rules from")
	}
	return aclsNaming(r.database.GetTopicAcls(), r.Username.Data, func(x any) string {
		return x.(*mqlOvhcloudCloudProjectDatabaseTopicAcl).Username.Data
	})
}

func (r *mqlOvhcloudCloudProjectDatabaseUser) schemaRegistryAcls() ([]any, error) {
	if r.database == nil {
		return nil, errors.New("ovhcloud: database user " + r.Id.Data + " has no service to read its schema registry access rules from")
	}
	return aclsNaming(r.database.GetSchemaRegistryAcls(), r.Username.Data, func(x any) string {
		return x.(*mqlOvhcloudCloudProjectDatabaseSchemaRegistryAcl).Username.Data
	})
}

// These engines have a `database` route, which lists the databases created
// in the engine.
var databaseEnginesWithLogicalDatabases = map[string]bool{
	"clickhouse":             true,
	"mysql":                  true,
	databaseEnginePostgresql: true,
}

// logicalDatabaseRecord is cloud.project.database.service.Database, GET
// /cloud/project/{serviceName}/database/{engine}/{clusterId}/database/{databaseId}.
type logicalDatabaseRecord struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Default *bool  `json:"default"`
}

// connectionPoolRecord is cloud.project.database.postgresql.ConnectionPool, GET
// /cloud/project/{serviceName}/database/postgresql/{clusterId}/connectionPool/{connectionPoolId}.
// The `uri` the API also returns is left out: a connection URI can embed a
// credential. `size` is left out as well: the schema gives it no unit.
type connectionPoolRecord struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Mode       string  `json:"mode"`
	Port       *int64  `json:"port"`
	SSLMode    *string `json:"sslMode"`
	DatabaseID string  `json:"databaseId"`
	UserID     *string `json:"userId"`
}

// userID is the identifier of the user the pool names, or "" when it names
// none.
func (rec *connectionPoolRecord) userID() string {
	if rec.UserID == nil {
		return ""
	}
	return *rec.UserID
}

// The databases and the connection pools hold the service they belong to,
// whose cached lists answer their references.
type mqlOvhcloudCloudProjectDatabaseLogicalDatabaseInternal struct {
	service *mqlOvhcloudCloudProjectDatabase
}

type mqlOvhcloudCloudProjectDatabaseConnectionPoolInternal struct {
	service    *mqlOvhcloudCloudProjectDatabase
	databaseID string
	userID     string
}

// engineList reads one list route below the engine route of the service: the
// identifiers, then each element. A detail record that leaves its identifier
// out gets the one it was listed under.
func (r *mqlOvhcloudCloudProjectDatabase) engineList(route string, fetch func(runtime *plugin.Runtime, path, action, id string) (plugin.Resource, error)) ([]any, error) {
	base, action := r.enginePath()
	base += "/" + route
	action += "/" + route + "/get"

	var ids []string
	if err := apiGet(r.MqlRuntime, base, action, &ids); err != nil {
		return nil, err
	}
	return fetchEach(r.MqlRuntime, ids, func(runtime *plugin.Runtime, id string) (plugin.Resource, error) {
		return fetch(runtime, base+"/"+esc(id), action, id)
	})
}

func (r *mqlOvhcloudCloudProjectDatabase) logicalDatabases() ([]any, error) {
	if !databaseEnginesWithLogicalDatabases[r.Engine.Data] {
		return []any{}, nil
	}
	return r.engineList("database", func(runtime *plugin.Runtime, path, action, id string) (plugin.Resource, error) {
		var rec logicalDatabaseRecord
		if err := apiGet(runtime, path, action, &rec); err != nil {
			return nil, err
		}
		if rec.ID == "" {
			rec.ID = id
		}
		d, err := newResource[*mqlOvhcloudCloudProjectDatabaseLogicalDatabase](runtime, ResourceOvhcloudCloudProjectDatabaseLogicalDatabase, map[string]*llx.RawData{
			"__id":      llx.StringData(r.__id + "/logicalDatabase/" + rec.ID),
			"id":        llx.StringData(rec.ID),
			"name":      llx.StringData(rec.Name),
			"isDefault": llx.BoolDataPtr(rec.Default),
		})
		if err != nil {
			return nil, err
		}
		d.service = r
		return d, nil
	})
}

func (r *mqlOvhcloudCloudProjectDatabase) connectionPools() ([]any, error) {
	if r.Engine.Data != databaseEnginePostgresql {
		return []any{}, nil
	}
	return r.engineList("connectionPool", func(runtime *plugin.Runtime, path, action, id string) (plugin.Resource, error) {
		var rec connectionPoolRecord
		if err := apiGet(runtime, path, action, &rec); err != nil {
			return nil, err
		}
		if rec.ID == "" {
			rec.ID = id
		}
		pool, err := newResource[*mqlOvhcloudCloudProjectDatabaseConnectionPool](runtime, ResourceOvhcloudCloudProjectDatabaseConnectionPool, map[string]*llx.RawData{
			"__id":           llx.StringData(r.__id + "/connectionPool/" + rec.ID),
			"id":             llx.StringData(rec.ID),
			"name":           llx.StringData(rec.Name),
			"mode":           llx.StringData(rec.Mode),
			"port":           llx.IntDataPtr(rec.Port),
			"sslMode":        llx.StringDataPtr(rec.SSLMode),
			"allowsAllUsers": llx.BoolData(rec.userID() == ""),
		})
		if err != nil {
			return nil, err
		}
		pool.service = r
		pool.databaseID = rec.DatabaseID
		pool.userID = rec.userID()
		return pool, nil
	})
}

// logicalDatabaseByID is the database of the service with the given
// identifier, from the cached database list, or nil when the identifier is
// empty or no database has it.
func (r *mqlOvhcloudCloudProjectDatabase) logicalDatabaseByID(id string) (*mqlOvhcloudCloudProjectDatabaseLogicalDatabase, error) {
	if id == "" {
		return nil, nil
	}
	index, err := r.logicalDatabaseIndex.get(func() (map[string]any, error) {
		dbs := r.GetLogicalDatabases()
		if dbs.Error != nil {
			return nil, dbs.Error
		}
		return indexBy(dbs.Data, func(x any) string { return x.(*mqlOvhcloudCloudProjectDatabaseLogicalDatabase).Id.Data }), nil
	})
	if err != nil {
		return nil, err
	}
	if d, ok := index[id]; ok {
		return d.(*mqlOvhcloudCloudProjectDatabaseLogicalDatabase), nil
	}
	return nil, nil
}

// userByID is the user of the service with the given identifier, from the
// cached user list, or nil when the identifier is empty or no user has it.
func (r *mqlOvhcloudCloudProjectDatabase) userByID(id string) (*mqlOvhcloudCloudProjectDatabaseUser, error) {
	if id == "" {
		return nil, nil
	}
	index, err := r.userIDIndex.get(func() (map[string]any, error) {
		users := r.GetUsers()
		if users.Error != nil {
			return nil, users.Error
		}
		return indexBy(users.Data, func(x any) string { return x.(*mqlOvhcloudCloudProjectDatabaseUser).Id.Data }), nil
	})
	if err != nil {
		return nil, err
	}
	if u, ok := index[id]; ok {
		return u.(*mqlOvhcloudCloudProjectDatabaseUser), nil
	}
	return nil, nil
}

func (r *mqlOvhcloudCloudProjectDatabaseConnectionPool) database() (*mqlOvhcloudCloudProjectDatabaseLogicalDatabase, error) {
	if r.service == nil {
		setNull(&r.Database)
		return nil, nil
	}
	d, err := r.service.logicalDatabaseByID(r.databaseID)
	if err != nil {
		return nil, err
	}
	if d == nil {
		setNull(&r.Database)
	}
	return d, nil
}

func (r *mqlOvhcloudCloudProjectDatabaseConnectionPool) user() (*mqlOvhcloudCloudProjectDatabaseUser, error) {
	if r.service == nil {
		setNull(&r.User)
		return nil, nil
	}
	u, err := r.service.userByID(r.userID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		setNull(&r.User)
	}
	return u, nil
}

func (r *mqlOvhcloudCloudProjectDatabaseLogicalDatabase) connectionPools() ([]any, error) {
	if r.service == nil {
		return nil, errors.New("ovhcloud: database " + r.Id.Data + " has no service to read its connection pools from")
	}
	pools := r.service.GetConnectionPools()
	if pools.Error != nil {
		return nil, pools.Error
	}
	res := []any{}
	if r.Id.Data == "" {
		return res, nil
	}
	for _, x := range pools.Data {
		if x.(*mqlOvhcloudCloudProjectDatabaseConnectionPool).databaseID == r.Id.Data {
			res = append(res, x)
		}
	}
	return res, nil
}
