// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"time"

	"github.com/aiven/go-client-codegen/handler/service"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aiven/connection"
	"go.mondoo.com/mql/types"
)

// --- cached reads ----------------------------------------------------------

// listServices reads every service of a project and keeps a compact record of
// each. include_secrets=false is sent explicitly so the API redacts passwords,
// keys and secret settings, and the full API record (user_config, connection
// info, node states, metadata) is dropped as soon as the fields the resources
// read have been taken from it, so a large project does not hold every
// service's full configuration in memory for the rest of the scan.
func listServices(conn *connection.AivenConnection, projectName string) ([]serviceRecord, error) {
	return connection.Cached(conn, "services/"+projectName, func() ([]serviceRecord, error) {
		res, err := conn.Client().ServiceList(context.Background(), projectName, service.ServiceListIncludeSecrets(false))
		if err != nil {
			return nil, connection.Classify(err)
		}
		warnIfCapped(len(res), "services", projectName)
		out := make([]serviceRecord, len(res))
		for i := range res {
			out[i] = compactService(projectName, &res[i])
		}
		return out, nil
	})
}

// servicesByName indexes a project's cached service list by name.
func servicesByName(conn *connection.AivenConnection, projectName string) (map[string]*serviceRecord, error) {
	return cachedIndex(conn, "services/"+projectName, func() ([]serviceRecord, error) { return listServices(conn, projectName) },
		func(r *serviceRecord) string { return r.name })
}

// serviceRecord is what the provider keeps of a listed service: the resource
// arguments, computed once, and the nested lists its sub-resources read.
type serviceRecord struct {
	projectName  string
	name         string
	vpcID        string
	args         map[string]*llx.RawData
	users        []serviceUser
	integrations []serviceIntegration
	acl          []service.AclOut
	kafkaAcl     []service.KafkaAclOut
}

// serviceUser keeps the non-secret fields of a service user. The password,
// access key and access certificate are never copied.
type serviceUser struct {
	username               string
	userType               string
	authentication         string
	passwordEncryptionType string
	passwordUpdatedAt      *time.Time
	accessCertNotAfter     *time.Time
}

// serviceIntegration keeps the fields of an integration the resource maps,
// leaving out its user_config and status payload.
type serviceIntegration struct {
	id                string
	integrationType   string
	description       string
	active            bool
	enabled           bool
	sourceProject     string
	sourceService     string
	sourceServiceType string
	sourceEndpointID  string
	destProject       string
	destService       string
	destServiceType   string
	destEndpointID    string
}

func compactService(projectName string, s *service.ServiceOut) serviceRecord {
	rec := serviceRecord{
		projectName: projectName,
		name:        s.ServiceName,
		vpcID:       s.ProjectVpcId,
		args:        serviceArgs(projectName, s),
		acl:         s.Acl,
		kafkaAcl:    s.KafkaAcl,
	}
	if len(s.Users) > 0 {
		rec.users = make([]serviceUser, len(s.Users))
		for i := range s.Users {
			rec.users[i] = compactServiceUser(&s.Users[i])
		}
	}
	if len(s.ServiceIntegrations) > 0 {
		rec.integrations = make([]serviceIntegration, len(s.ServiceIntegrations))
		for i := range s.ServiceIntegrations {
			in := &s.ServiceIntegrations[i]
			rec.integrations[i] = serviceIntegration{
				id:                in.ServiceIntegrationId,
				integrationType:   string(in.IntegrationType),
				description:       in.Description,
				active:            in.Active,
				enabled:           in.Enabled,
				sourceProject:     in.SourceProject,
				sourceService:     in.SourceService,
				sourceServiceType: in.SourceServiceType,
				sourceEndpointID:  strPtr(in.SourceEndpointId),
				destProject:       in.DestProject,
				destService:       strPtr(in.DestService),
				destServiceType:   in.DestServiceType,
				destEndpointID:    strPtr(in.DestEndpointId),
			}
		}
	}
	return rec
}

func compactServiceUser(u *service.UserOut) serviceUser {
	return serviceUser{
		username:               u.Username,
		userType:               u.Type,
		authentication:         string(u.Authentication),
		passwordEncryptionType: string(u.PasswordEncryptionType),
		passwordUpdatedAt:      u.PasswordUpdatedTime,
		accessCertNotAfter:     u.AccessCertNotValidAfterTime,
	}
}

func listServiceVersions(conn *connection.AivenConnection) ([]service.ServiceVersionOut, error) {
	return connection.Cached(conn, "serviceversions", func() ([]service.ServiceVersionOut, error) {
		res, err := conn.Client().ListServiceVersions(context.Background())
		return res, connection.Classify(err)
	})
}

// --- service --------------------------------------------------------------

type mqlAivenServiceInternal struct {
	projectName string
	vpcID       string
	record      *serviceRecord
}

func newService(runtime *plugin.Runtime, rec *serviceRecord) (*mqlAivenService, error) {
	// The record's arguments are shared by every resource built from it, so
	// the resource gets its own copy of the map.
	args := make(map[string]*llx.RawData, len(rec.args))
	for k, v := range rec.args {
		args[k] = v
	}
	res, err := CreateResource(runtime, "aiven.service", args)
	if err != nil {
		return nil, err
	}
	svc := res.(*mqlAivenService)
	svc.projectName = rec.projectName
	svc.vpcID = rec.vpcID
	svc.record = rec
	return svc, nil
}

// serviceArgs maps a service to resource arguments. It reads only the
// settings named here from user_config, never the whole map, so a secret
// setting cannot surface. Connection info, the service URI and user
// credentials are never read.
func serviceArgs(projectName string, s *service.ServiceOut) map[string]*llx.RawData {
	uc := s.UserConfig

	maint := s.Maintenance
	maintDow, maintTime, maintEnabled, pending := llx.NilData, llx.NilData, llx.NilData, llx.NilData
	if maint != nil {
		maintDow = llx.StringData(string(maint.Dow))
		maintTime = llx.StringData(maint.Time)
		maintEnabled = llx.BoolData(maint.Enabled)
		pending = llx.IntData(int64(len(maint.Updates)))
	}

	backups := make([]any, 0, len(s.Backups))
	var last time.Time
	for _, b := range s.Backups {
		entry := map[string]any{
			"backupTime":      b.BackupTime.UTC().Format(time.RFC3339),
			"dataSize":        int64(b.DataSize),
			"storageLocation": strPtr(b.StorageLocation),
		}
		if b.Incremental != nil {
			entry["incremental"] = *b.Incremental
		}
		backups = append(backups, entry)
		if b.BackupTime.After(last) {
			last = b.BackupTime
		}
	}

	return map[string]*llx.RawData{
		"__id":                      llx.StringData(projectName + "/" + s.ServiceName),
		"name":                      llx.StringData(s.ServiceName),
		"type":                      llx.StringData(s.ServiceType),
		"cloudName":                 llx.StringData(s.CloudName),
		"cloudDescription":          llx.StringData(strPtr(s.CloudDescription)),
		"plan":                      llx.StringData(s.Plan),
		"state":                     llx.StringData(string(s.State)),
		"version":                   llx.StringData(serviceVersion(s.ServiceType, uc)),
		"terminationProtection":     llx.BoolData(s.TerminationProtection),
		"createdAt":                 timeData(s.CreateTime),
		"updatedAt":                 timeData(s.UpdateTime),
		"nodeCount":                 intPtrData(s.NodeCount),
		"diskSpaceMb":               intPtrData(s.DiskSpaceMb),
		"tags":                      llx.MapData(strMap(s.Tags), types.String),
		"ipFilters":                 llx.ArrayData(strSlice(ipFilters(uc)), types.String),
		"publicAccess":              llx.MapData(accessMap(uc, "public_access"), types.Bool),
		"privateAccess":             llx.MapData(accessMap(uc, "private_access"), types.Bool),
		"staticIpsEnabled":          llx.BoolData(configBool(uc, "static_ips")),
		"backupHour":                configInt(uc, "backup_hour"),
		"backupMinute":              configInt(uc, "backup_minute"),
		"maintenanceWindowDow":      maintDow,
		"maintenanceWindowTime":     maintTime,
		"maintenanceWindowEnabled":  maintEnabled,
		"pendingMaintenanceUpdates": pending,
		"backups":                   llx.ArrayData(backups, types.Dict),
		"lastBackupAt":              timeData(last),
		"cmkId":                     llx.StringData(strPtr(s.CMKId)),
	}
}

// serviceVersion reads the major version from the type's version setting,
// for example pg_version for pg and kafka_version for kafka.
func serviceVersion(serviceType string, uc map[string]any) string {
	v, ok := uc[serviceType+"_version"]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case float64:
		if x == math.Trunc(x) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		return fmt.Sprint(x)
	}
}

// ipFilters reads ip_filter, which the API returns either as a list of CIDR
// strings or as a list of {network, description} objects.
func ipFilters(uc map[string]any) []string {
	raw, ok := uc["ip_filter"].([]any)
	if !ok {
		return []string{}
	}
	out := make([]string, 0, len(raw))
	for _, e := range raw {
		switch x := e.(type) {
		case string:
			out = append(out, x)
		case map[string]any:
			if n, ok := x["network"].(string); ok {
				out = append(out, n)
			}
		}
	}
	return out
}

// accessMap reads a public_access or private_access block: component name to
// whether it is reachable that way. Non-boolean entries are skipped.
func accessMap(uc map[string]any, key string) map[string]any {
	out := map[string]any{}
	raw, ok := uc[key].(map[string]any)
	if !ok {
		return out
	}
	for k, v := range raw {
		if b, ok := v.(bool); ok {
			out[k] = b
		}
	}
	return out
}

func configBool(uc map[string]any, key string) bool {
	b, _ := uc[key].(bool)
	return b
}

// configInt reads a numeric setting, or null when it is not set.
func configInt(uc map[string]any, key string) *llx.RawData {
	f, ok := uc[key].(float64)
	if !ok {
		return llx.NilData
	}
	return llx.IntData(int64(f))
}

// serviceByName resolves a service from the project's cached service list,
// or nil when the token cannot see it.
func serviceByName(runtime *plugin.Runtime, projectName, name string) (*mqlAivenService, error) {
	if projectName == "" || name == "" {
		return nil, nil
	}
	p, err := findProject(aivenConn(runtime), projectName)
	if err != nil || p == nil {
		return nil, err
	}
	byName, err := servicesByName(aivenConn(runtime), projectName)
	if err != nil {
		return nil, err
	}
	rec, ok := byName[name]
	if !ok {
		return nil, nil
	}
	return newService(runtime, rec)
}

// initAivenService resolves a service selected by name against the cached
// service lists of the projects the token can read. A name used in more than
// one project is an ambiguity error rather than the first match.
func initAivenService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	name, ok := stringArg(args, "name")
	if conn := aivenConn(runtime); !ok && conn.Service() != "" {
		// On a discovered service asset, aiven.service is that service.
		svc, err := serviceByName(runtime, conn.Project(), conn.Service())
		if err != nil {
			return nil, nil, err
		}
		if svc == nil {
			return nil, nil, fmt.Errorf("aiven.service %q in project %q not found", conn.Service(), conn.Project())
		}
		return args, svc, nil
	}
	if !ok {
		return nil, nil, fmt.Errorf(`aiven.service needs a name, for example aiven.service(name: "pg-prod")`)
	}
	conn := aivenConn(runtime)
	projects, err := listProjects(conn)
	if err != nil {
		return nil, nil, err
	}
	// Read the service lists of all projects up front, a few at a time, so
	// the lookup below resolves from the cache instead of waiting on one
	// project after another. Errors are picked up again by the loop.
	forEachBounded(len(projects), func(i int) {
		_, _ = listServices(conn, projects[i].ProjectName)
	})
	var found *mqlAivenService
	for i := range projects {
		svc, err := serviceByName(runtime, projects[i].ProjectName, name)
		if errors.Is(err, llx.ErrForbidden) {
			// One project refusing its service list is a gap in that project,
			// not a failed lookup across all of them.
			log.Debug().Err(err).Str("project", projects[i].ProjectName).Msg("aiven> skipping project whose services cannot be listed")
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if svc == nil {
			continue
		}
		if found != nil {
			return nil, nil, fmt.Errorf("aiven.service with name %q exists in projects %q and %q, select it through its project, for example aiven.project(name: %q).services.where(name == %q)",
				name, found.projectName, svc.projectName, svc.projectName, name)
		}
		found = svc
	}
	if found == nil {
		return nil, nil, fmt.Errorf("aiven.service with name %q not found", name)
	}
	return args, found, nil
}

// findVersion returns Aiven's lifecycle entry for a service type and major
// version, or nil.
func findVersion(versions []service.ServiceVersionOut, serviceType, version string) *service.ServiceVersionOut {
	if version == "" {
		return nil
	}
	for i := range versions {
		v := versions[i]
		if strPtr(v.ServiceType) == serviceType && strPtr(v.MajorVersion) == version {
			return &versions[i]
		}
	}
	return nil
}

func (s *mqlAivenService) versionInfo() (*service.ServiceVersionOut, error) {
	versions, err := listServiceVersions(aivenConn(s.MqlRuntime))
	if err != nil {
		return nil, err
	}
	return findVersion(versions, s.Type.Data, s.Version.Data), nil
}

func (s *mqlAivenService) versionState() (string, error) {
	v, err := s.versionInfo()
	if err != nil {
		return "", err
	}
	if v == nil {
		setNull(&s.VersionState)
		return "", nil
	}
	return string(v.State), nil
}

func (s *mqlAivenService) versionEndOfLifeAt() (*time.Time, error) {
	v, err := s.versionInfo()
	if err != nil {
		return nil, err
	}
	if v == nil || v.AivenEndOfLifeTime == nil {
		setNull(&s.VersionEndOfLifeAt)
		return nil, nil
	}
	return v.AivenEndOfLifeTime, nil
}

func (s *mqlAivenService) versionUpstreamEndOfLifeAt() (*time.Time, error) {
	v, err := s.versionInfo()
	if err != nil {
		return nil, err
	}
	if v == nil || v.UpstreamEndOfLifeTime == nil {
		setNull(&s.VersionUpstreamEndOfLifeAt)
		return nil, nil
	}
	return v.UpstreamEndOfLifeTime, nil
}

func (s *mqlAivenService) project() (*mqlAivenProject, error) {
	p, err := projectByName(s.MqlRuntime, s.projectName)
	if err != nil {
		return nil, err
	}
	if p == nil {
		setNull(&s.Project)
	}
	return p, nil
}

func (s *mqlAivenService) projectVpc() (*mqlAivenProjectVpc, error) {
	v, err := vpcByID(s.MqlRuntime, s.projectName, s.vpcID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		setNull(&s.ProjectVpc)
	}
	return v, nil
}

func (s *mqlAivenService) staticIps() ([]any, error) {
	ips, err := listStaticIPs(aivenConn(s.MqlRuntime), s.projectName)
	if err != nil {
		return nil, err
	}
	return newStaticIPs(s.MqlRuntime, s.projectName, ips, s.Name.Data)
}

func (s *mqlAivenService) users() ([]any, error) {
	if s.record == nil {
		return []any{}, nil
	}
	res := make([]any, 0, len(s.record.users))
	for i := range s.record.users {
		r, err := CreateResource(s.MqlRuntime, "aiven.service.user", serviceUserArgs(s.__id, &s.record.users[i]))
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// serviceUserArgs maps a service user to resource arguments. The password,
// access key and access certificate are never read.
func serviceUserArgs(parent string, u *serviceUser) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                   llx.StringData(parent + "/" + u.username),
		"username":               llx.StringData(u.username),
		"type":                   llx.StringData(u.userType),
		"authentication":         llx.StringData(u.authentication),
		"passwordEncryptionType": llx.StringData(u.passwordEncryptionType),
		"passwordUpdatedAt":      timePtrData(u.passwordUpdatedAt),
		"accessCertNotAfter":     timePtrData(u.accessCertNotAfter),
	}
}

func (s *mqlAivenService) integrations() ([]any, error) {
	if s.record == nil {
		return []any{}, nil
	}
	res := make([]any, 0, len(s.record.integrations))
	for i := range s.record.integrations {
		in := &s.record.integrations[i]
		r, err := CreateResource(s.MqlRuntime, "aiven.service.integration", map[string]*llx.RawData{
			"__id":                          llx.StringData(in.id),
			"id":                            llx.StringData(in.id),
			"type":                          llx.StringData(in.integrationType),
			"description":                   llx.StringData(in.description),
			"active":                        llx.BoolData(in.active),
			"enabled":                       llx.BoolData(in.enabled),
			"sourceServiceProjectName":      llx.StringData(in.sourceProject),
			"sourceServiceName":             llx.StringData(in.sourceService),
			"sourceServiceType":             llx.StringData(in.sourceServiceType),
			"sourceEndpointId":              llx.StringData(in.sourceEndpointID),
			"destinationServiceProjectName": llx.StringData(in.destProject),
			"destinationServiceName":        llx.StringData(in.destService),
			"destinationServiceType":        llx.StringData(in.destServiceType),
			"destinationEndpointId":         llx.StringData(in.destEndpointID),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (i *mqlAivenServiceIntegration) sourceService() (*mqlAivenService, error) {
	s, err := serviceByName(i.MqlRuntime, i.SourceServiceProjectName.Data, i.SourceServiceName.Data)
	if err != nil {
		return nil, err
	}
	if s == nil {
		setNull(&i.SourceService)
	}
	return s, nil
}

func (i *mqlAivenServiceIntegration) destinationService() (*mqlAivenService, error) {
	s, err := serviceByName(i.MqlRuntime, i.DestinationServiceProjectName.Data, i.DestinationServiceName.Data)
	if err != nil {
		return nil, err
	}
	if s == nil {
		setNull(&i.DestinationService)
	}
	return s, nil
}

func (i *mqlAivenServiceIntegration) sourceServiceProject() (*mqlAivenProject, error) {
	p, err := projectByName(i.MqlRuntime, i.SourceServiceProjectName.Data)
	if err != nil {
		return nil, err
	}
	if p == nil {
		setNull(&i.SourceServiceProject)
	}
	return p, nil
}

func (i *mqlAivenServiceIntegration) destinationServiceProject() (*mqlAivenProject, error) {
	p, err := projectByName(i.MqlRuntime, i.DestinationServiceProjectName.Data)
	if err != nil {
		return nil, err
	}
	if p == nil {
		setNull(&i.DestinationServiceProject)
	}
	return p, nil
}

func (s *mqlAivenService) kafkaAcls() ([]any, error) {
	if s.record == nil {
		return []any{}, nil
	}
	res := make([]any, 0, len(s.record.acl))
	for i := range s.record.acl {
		a := s.record.acl[i]
		id := strPtr(a.Id)
		key := id
		if key == "" {
			key = string(a.Permission) + "/" + a.Username + "/" + a.Topic
		}
		r, err := CreateResource(s.MqlRuntime, "aiven.service.kafkaAcl", map[string]*llx.RawData{
			"__id":       llx.StringData(s.__id + "/acl/" + key),
			"id":         llx.StringData(id),
			"username":   llx.StringData(a.Username),
			"topic":      llx.StringData(a.Topic),
			"permission": llx.StringData(string(a.Permission)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (s *mqlAivenService) kafkaNativeAcls() ([]any, error) {
	if s.record == nil {
		return []any{}, nil
	}
	res := make([]any, 0, len(s.record.kafkaAcl))
	for i := range s.record.kafkaAcl {
		a := s.record.kafkaAcl[i]
		r, err := CreateResource(s.MqlRuntime, "aiven.service.kafkaNativeAcl", map[string]*llx.RawData{
			"__id":           llx.StringData(s.__id + "/nativeacl/" + a.Id),
			"id":             llx.StringData(a.Id),
			"principal":      llx.StringData(a.Principal),
			"host":           llx.StringData(a.Host),
			"operation":      llx.StringData(string(a.Operation)),
			"permissionType": llx.StringData(string(a.PermissionType)),
			"resourceType":   llx.StringData(string(a.ResourceType)),
			"resourceName":   llx.StringData(a.ResourceName),
			"patternType":    llx.StringData(string(a.PatternType)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// --- Kafka topics ---------------------------------------------------------

type mqlAivenServiceKafkaTopicInternal struct {
	project      string
	ownerGroupID string
}

func (s *mqlAivenService) kafkaTopics() ([]any, error) {
	if s.Type.Data != "kafka" {
		return []any{}, nil
	}
	topics, err := aivenConn(s.MqlRuntime).Client().ServiceKafkaTopicList(context.Background(), s.projectName, s.Name.Data)
	if err != nil {
		return nil, connection.Classify(err)
	}
	warnIfCapped(len(topics), "Kafka topics", s.projectName+"/"+s.Name.Data)
	res := make([]any, 0, len(topics))
	for i := range topics {
		t := topics[i]
		tags := make(map[string]any, len(t.Tags))
		for _, tag := range t.Tags {
			tags[tag.Key] = tag.Value
		}
		r, err := CreateResource(s.MqlRuntime, "aiven.service.kafkaTopic", map[string]*llx.RawData{
			"__id":                 llx.StringData(s.__id + "/topic/" + t.TopicName),
			"name":                 llx.StringData(t.TopicName),
			"description":          llx.StringData(t.TopicDescription),
			"state":                llx.StringData(string(t.State)),
			"partitions":           llx.IntData(int64(t.Partitions)),
			"replication":          llx.IntData(int64(t.Replication)),
			"minInsyncReplicas":    llx.IntData(int64(t.MinInsyncReplicas)),
			"retentionHours":       llx.IntData(int64(t.RetentionHours)),
			"retentionBytes":       llx.IntData(int64(t.RetentionBytes)),
			"cleanupPolicy":        llx.StringData(t.CleanupPolicy),
			"remoteStorageEnabled": boolPtrData(t.RemoteStorageEnable),
			"tags":                 llx.MapData(tags, types.String),
		})
		if err != nil {
			return nil, err
		}
		topic := r.(*mqlAivenServiceKafkaTopic)
		topic.project = s.projectName
		topic.ownerGroupID = t.OwnerUserGroupId
		res = append(res, topic)
	}
	sort.SliceStable(res, func(a, b int) bool {
		return res[a].(*mqlAivenServiceKafkaTopic).Name.Data < res[b].(*mqlAivenServiceKafkaTopic).Name.Data
	})
	return res, nil
}

func (t *mqlAivenServiceKafkaTopic) ownerUserGroup() (*mqlAivenOrganizationUserGroup, error) {
	if t.ownerGroupID == "" {
		setNull(&t.OwnerUserGroup)
		return nil, nil
	}
	p, err := findProject(aivenConn(t.MqlRuntime), t.project)
	if err != nil {
		return nil, err
	}
	if p == nil {
		setNull(&t.OwnerUserGroup)
		return nil, nil
	}
	g, err := userGroupByID(t.MqlRuntime, p.OrganizationId, t.ownerGroupID)
	if err != nil {
		return nil, err
	}
	if g == nil {
		setNull(&t.OwnerUserGroup)
	}
	return g, nil
}
