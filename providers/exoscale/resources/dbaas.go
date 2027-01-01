// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	v3 "github.com/exoscale/egoscale/v3"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/exoscale/connection"
	"go.mondoo.com/mql/types"
)

type mqlExoscaleDbaasServiceInternal struct {
	detailLock sync.Mutex
	detailDone bool
	detailErr  error
	// Routes of the service's components (public, dynamic, private,
	// privatelink); nil when the engine detail reported none.
	cacheRoutes []string
	// Users and backups of the engine detail; engineKnown is false for a
	// service type this provider does not read, which leaves both lists null.
	engineKnown  bool
	cacheUsers   []dbaasUser
	cacheBackups []v3.DBAASServiceBackup
	// Pending updates of the maintenance block; maintenanceKnown is false when
	// the engine detail reported no maintenance block, which leaves the list
	// null.
	maintenanceKnown bool
	cacheUpdates     []v3.DBAASServiceUpdate
	// Access control lists, read with their own API call; cacheAcls holds the
	// ACL fields by name once aclDone is set.
	aclLock   sync.Mutex
	aclDone   bool
	aclErr    error
	cacheAcls map[string]*llx.RawData
}

func dbaasMqlID(zone, name string) string {
	return "exoscale.dbaas.service/" + zone + "/" + name
}

func (r *mqlExoscaleDbaasService) id() (string, error) {
	return dbaasMqlID(r.Zone.Data, r.Name.Data), nil
}

func (r *mqlExoscale) dbaasServices() ([]any, error) {
	items, err := listAllZones(r.MqlRuntime, "list-dbaas-services", func(c *v3.Client) ([]v3.DBAASServiceCommon, error) {
		res, err := c.ListDBAASServices(ctx())
		if err != nil {
			return nil, err
		}
		return res.DBAASServices, nil
	})
	if err != nil {
		return nil, err
	}
	// DBaaS services carry no labels, so a label include filter drops them.
	filters := conn(r.MqlRuntime).Filters
	out := make([]any, 0, len(items))
	for _, it := range items {
		s := it.item
		if filters.IsFilteredOut(nil) {
			continue
		}
		// The record carries its own zone; prefer it over the endpoint asked.
		zone := s.Zone
		if zone == "" {
			zone = it.zone
		}
		res, err := CreateResource(r.MqlRuntime, "exoscale.dbaas.service", map[string]*llx.RawData{
			"__id":                  llx.StringData(dbaasMqlID(zone, string(s.Name))),
			"name":                  llx.StringData(string(s.Name)),
			"zone":                  llx.StringData(zone),
			"type":                  llx.StringData(string(s.Type)),
			"plan":                  llx.StringData(s.Plan),
			"state":                 llx.StringData(string(s.State)),
			"nodeCount":             llx.IntData(s.NodeCount),
			"nodeCpuCount":          llx.IntData(s.NodeCPUCount),
			"nodeMemory":            llx.IntData(s.NodeMemory),
			"diskSize":              llx.IntData(s.DiskSize),
			"terminationProtection": boolData(s.TerminationProtection),
			"created":               timeData(s.CreatedAT),
			"updated":               timeData(s.UpdatedAT),
			"notifications":         llx.ArrayData(notificationDicts(s.Notifications), types.Dict),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func initExoscaleDbaasService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	name, zone := stringArg(args, "name"), stringArg(args, "zone")
	if name == "" {
		c := conn(runtime).Conf
		name = connection.AssetOption(c, connection.OptionDbaasService)
		zone = connection.AssetOption(c, connection.OptionZone)
	}
	if name == "" {
		return nil, nil, fmt.Errorf("exoscale.dbaas.service requires a name, for example exoscale.dbaas.service(name: \"my-db\", zone: \"ch-gva-2\")")
	}
	ns, err := root(runtime)
	if err != nil {
		return nil, nil, err
	}
	list := ns.GetDbaasServices()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	for _, e := range list.Data {
		s := e.(*mqlExoscaleDbaasService)
		if s.Name.Data == name && (zone == "" || s.Zone.Data == zone) {
			return args, s, nil
		}
	}
	return nil, nil, fmt.Errorf("exoscale.dbaas.service %q not found", name)
}

// dbaasDetail is the part of the per-engine service record this resource
// reads. Every engine has its own GET operation and response type.
type dbaasDetail struct {
	version     *string
	ipFilter    []string
	maintenance *v3.DBAASServiceMaintenance
	routes      []string
	components  []dbaasComponent
	nodeStates  []v3.DBAASNodeState
	// Engine settings; each is set only for its own engine.
	kafka      *kafkaEngineSettings
	mysql      *mysqlEngineSettings
	pg         *pgEngineSettings
	valkey     *v3.JSONSchemaValkey
	opensearch *v3.JSONSchemaOpensearch
	grafana    *v3.JSONSchemaGrafana
	users      []dbaasUser
	// backupSchedule is set only by engines with a configurable schedule
	// (PostgreSQL and MySQL).
	backupSchedule *dbaasBackupSchedule
	backups        []v3.DBAASServiceBackup
}

type kafkaEngineSettings struct {
	broker         *v3.JSONSchemaKafka
	schemaRegistry *v3.JSONSchemaSchemaRegistry
	authentication *v3.DBAASServiceKafkaAuthenticationMethods
}

// dbaasUser is one account of a service. Every engine has its own user type;
// the password and the access key they carry are never copied.
type dbaasUser struct {
	name     string
	userType string
	// replicationAllowed is set only by PostgreSQL.
	replicationAllowed *bool
	// authenticationPlugin is set only by MySQL.
	authenticationPlugin string
	// accessCertExpiry is set only by Kafka.
	accessCertExpiry time.Time
	// accessControl is set only by Valkey.
	accessControl *v3.DBAASServiceValkeyUsersAccessControl
}

type dbaasBackupSchedule struct {
	hour   int64
	minute int64
}

// mapUsers converts an engine's user list. No users is an empty list.
func mapUsers[U any](users []U, conv func(U) dbaasUser) []dbaasUser {
	out := make([]dbaasUser, 0, len(users))
	for _, u := range users {
		out = append(out, conv(u))
	}
	return out
}

type mysqlEngineSettings struct {
	settings *v3.JSONSchemaMysql
}

type pgEngineSettings struct {
	server    *v3.JSONSchemaPG
	pgbouncer *v3.JSONSchemaPgbouncer
	pgaudit   *v3.JSONSchemaPgaudit
}

// dbaasComponent is one connection endpoint of a service. Every engine has
// its own component type with the same core fields.
type dbaasComponent struct {
	component string
	host      string
	port      int64
	route     string
	usage     string
	// ssl is set only by engines whose components may disable encryption.
	ssl *bool
	// kafkaAuth is set only by Kafka.
	kafkaAuth string
}

// newDbaasDetail builds the detail from an engine's fields and its components
// converted to dbaasComponent.
func newDbaasDetail(version *string, ipFilter []string, maintenance *v3.DBAASServiceMaintenance, components []dbaasComponent) *dbaasDetail {
	d := &dbaasDetail{version: version, ipFilter: ipFilter, maintenance: maintenance, components: components}
	if len(components) > 0 {
		d.routes = make([]string, 0, len(components))
		for _, c := range components {
			d.routes = append(d.routes, c.route)
		}
	}
	return d
}

// mapComponents converts an engine's component list; nil stays nil.
func mapComponents[C any](components []C, conv func(C) dbaasComponent) []dbaasComponent {
	if len(components) == 0 {
		return nil
	}
	out := make([]dbaasComponent, 0, len(components))
	for _, c := range components {
		out = append(out, conv(c))
	}
	return out
}

// endpointDicts renders components as the endpoints field. ssl is null when
// the engine does not report it, which means the endpoint is always
// encrypted.
func endpointDicts(components []dbaasComponent) []any {
	out := make([]any, 0, len(components))
	for _, c := range components {
		var ssl any
		if c.ssl != nil {
			ssl = *c.ssl
		}
		out = append(out, map[string]any{
			"component":                 c.component,
			"host":                      c.host,
			"port":                      c.port,
			"route":                     c.route,
			"usage":                     c.usage,
			"ssl":                       ssl,
			"kafkaAuthenticationMethod": c.kafkaAuth,
		})
	}
	return out
}

func fetchDbaasDetail(c *v3.Client, serviceType, name string) (*dbaasDetail, string, error) {
	str := func(s string) *string { return &s }
	switch serviceType {
	case "pg":
		s, err := c.GetDBAASServicePG(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-service-pg", err
		}
		d := newDbaasDetail(str(s.Version), s.IPFilter, s.Maintenance, mapComponents(s.Components, func(c v3.DBAASServicePGComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage)}
		}))
		d.backups, d.nodeStates = s.Backups, s.NodeStates
		if b := s.BackupSchedule; b != nil {
			d.backupSchedule = &dbaasBackupSchedule{hour: b.BackupHour, minute: b.BackupMinute}
		}
		d.pg = &pgEngineSettings{server: s.PGSettings, pgbouncer: s.PgbouncerSettings, pgaudit: s.PgauditSettings}
		d.users = mapUsers(s.Users, func(u v3.DBAASServicePGUsers) dbaasUser {
			return dbaasUser{name: u.Username, userType: u.Type, replicationAllowed: u.AllowReplication}
		})
		return d, "", nil
	case "mysql":
		s, err := c.GetDBAASServiceMysql(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-service-mysql", err
		}
		d := newDbaasDetail(str(s.Version), s.IPFilter, s.Maintenance, mapComponents(s.Components, func(c v3.DBAASServiceMysqlComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage)}
		}))
		d.mysql = &mysqlEngineSettings{settings: s.MysqlSettings}
		d.backups, d.nodeStates = s.Backups, s.NodeStates
		if b := s.BackupSchedule; b != nil {
			d.backupSchedule = &dbaasBackupSchedule{hour: b.BackupHour, minute: b.BackupMinute}
		}
		d.users = mapUsers(s.Users, func(u v3.DBAASServiceMysqlUsers) dbaasUser {
			return dbaasUser{name: u.Username, userType: u.Type, authenticationPlugin: u.Authentication}
		})
		return d, "", nil
	case "valkey":
		s, err := c.GetDBAASServiceValkey(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-service-valkey", err
		}
		d := newDbaasDetail(str(s.Version), s.IPFilter, s.Maintenance, mapComponents(s.Components, func(c v3.DBAASServiceValkeyComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage), ssl: c.SSL}
		}))
		d.backups, d.nodeStates = s.Backups, s.NodeStates
		d.valkey = s.ValkeySettings
		d.users = mapUsers(s.Users, func(u v3.DBAASServiceValkeyUsers) dbaasUser {
			return dbaasUser{name: u.Username, userType: u.Type, accessControl: u.AccessControl}
		})
		return d, "", nil
	case "kafka":
		s, err := c.GetDBAASServiceKafka(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-service-kafka", err
		}
		d := newDbaasDetail(str(s.Version), s.IPFilter, s.Maintenance, mapComponents(s.Components, func(c v3.DBAASServiceKafkaComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage), kafkaAuth: string(c.KafkaAuthenticationMethod)}
		}))
		d.kafka = &kafkaEngineSettings{broker: s.KafkaSettings, schemaRegistry: s.SchemaRegistrySettings, authentication: s.AuthenticationMethods}
		d.backups, d.nodeStates = s.Backups, s.NodeStates
		d.users = mapUsers(s.Users, func(u v3.DBAASServiceKafkaUsers) dbaasUser {
			return dbaasUser{name: u.Username, userType: u.Type, accessCertExpiry: u.AccessCertExpiry}
		})
		return d, "", nil
	case "opensearch":
		s, err := c.GetDBAASServiceOpensearch(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-service-opensearch", err
		}
		d := newDbaasDetail(str(s.Version), s.IPFilter, s.Maintenance, mapComponents(s.Components, func(c v3.DBAASServiceOpensearchComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage)}
		}))
		d.backups, d.nodeStates = s.Backups, s.NodeStates
		d.opensearch = s.OpensearchSettings
		d.users = mapUsers(s.Users, func(u v3.DBAASServiceOpensearchUsers) dbaasUser {
			return dbaasUser{name: u.Username, userType: u.Type}
		})
		return d, "", nil
	case "grafana":
		s, err := c.GetDBAASServiceGrafana(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-service-grafana", err
		}
		d := newDbaasDetail(str(s.Version), s.IPFilter, s.Maintenance, mapComponents(s.Components, func(c v3.DBAASServiceGrafanaComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage)}
		}))
		d.backups, d.nodeStates = s.Backups, s.NodeStates
		d.grafana = s.GrafanaSettings
		d.users = mapUsers(s.Users, func(u v3.DBAASServiceGrafanaUsers) dbaasUser {
			return dbaasUser{name: u.Username, userType: u.Type}
		})
		return d, "", nil
	case "clickhouse":
		s, err := c.GetDBAASServiceClickhouse(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-service-clickhouse", err
		}
		d := newDbaasDetail(str(s.Version), s.IPFilter, s.Maintenance, mapComponents(s.Components, func(c v3.DBAASServiceClickhouseComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage), ssl: c.SSL}
		}))
		d.backups, d.nodeStates = s.Backups, s.NodeStates
		d.users = mapUsers(s.Users, func(u v3.DBAASClickhouseUser) dbaasUser {
			return dbaasUser{name: string(u.Username)}
		})
		return d, "", nil
	case "thanos":
		s, err := c.GetDBAASServiceThanos(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-service-thanos", err
		}
		d := newDbaasDetail(nil, s.IPFilter, s.Maintenance, mapComponents(s.Components, func(c v3.DBAASServiceThanosComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage), ssl: c.SSL}
		}))
		d.backups, d.nodeStates = s.Backups, s.NodeStates
		d.users = mapUsers(s.Users, func(u v3.DBAASServiceThanosUsers) dbaasUser {
			return dbaasUser{name: u.Username, userType: u.Type}
		})
		return d, "", nil
	}
	return nil, "", nil
}

// loadDetail reads the engine-specific record once and fills every field
// that only it carries. An engine this provider does not know leaves them
// null rather than guessing.
func (r *mqlExoscaleDbaasService) loadDetail() error {
	r.detailLock.Lock()
	defer r.detailLock.Unlock()
	if r.detailDone {
		return r.detailErr
	}
	r.detailDone = true

	z, ok, err := zoneByName(r.MqlRuntime, r.Zone.Data)
	if err != nil {
		r.detailErr = err
		return err
	}
	if !ok {
		r.detailErr = fmt.Errorf("exoscale.dbaas.service %s: zone %q is not queried by this connection", r.Name.Data, r.Zone.Data)
		return r.detailErr
	}
	d, op, err := fetchDbaasDetail(conn(r.MqlRuntime).ZoneClient(z), r.Type.Data, r.Name.Data)
	if err != nil {
		r.detailErr = classifyError(err, op)
		return r.detailErr
	}
	r.applyDetail(d)
	return nil
}

func (r *mqlExoscaleDbaasService) applyDetail(d *dbaasDetail) {
	null := plugin.StateIsSet | plugin.StateIsNull
	set := plugin.StateIsSet
	r.Version.State, r.IpFilter.State, r.MaintenanceDow.State, r.MaintenanceTime.State = null, null, null, null
	r.Endpoints.State = null
	s := engineSettingFields(d)
	setFromRaw(&r.KafkaOauthbearerAllowUnverifiedAudience, s["kafkaOauthbearerAllowUnverifiedAudience"])
	setFromRaw(&r.KafkaOauthbearerAllowUnverifiedIssuer, s["kafkaOauthbearerAllowUnverifiedIssuer"])
	setFromRaw(&r.KafkaAuditLog, s["kafkaAuditLog"])
	setFromRaw(&r.KafkaSettings, s["kafkaSettings"])
	setFromRaw(&r.SchemaRegistryOauthbearerAuthenticationEnabled, s["schemaRegistryOauthbearerAuthenticationEnabled"])
	setFromRaw(&r.SchemaRegistryOauthbearerAuthorizationEnabled, s["schemaRegistryOauthbearerAuthorizationEnabled"])
	setFromRaw(&r.MysqlAutomaticSpPrivileges, s["mysqlAutomaticSpPrivileges"])
	setFromRaw(&r.MysqlMaxConnections, s["mysqlMaxConnections"])
	setFromRaw(&r.MysqlMaxUserConnections, s["mysqlMaxUserConnections"])
	setFromRaw(&r.MysqlEventSchedulerEnabled, s["mysqlEventSchedulerEnabled"])
	setFromRaw(&r.KafkaCertificateAuthenticationEnabled, s["kafkaCertificateAuthenticationEnabled"])
	setFromRaw(&r.KafkaSaslAuthenticationEnabled, s["kafkaSaslAuthenticationEnabled"])
	setFromRaw(&r.PgSettings, s["pgSettings"])
	setFromRaw(&r.PgbouncerSettings, s["pgbouncerSettings"])
	setFromRaw(&r.PgauditSettings, s["pgauditSettings"])
	setFromRaw(&r.MysqlSettings, s["mysqlSettings"])
	setFromRaw(&r.ValkeySettings, s["valkeySettings"])
	setFromRaw(&r.ValkeySslEnabled, s["valkeySslEnabled"])
	setFromRaw(&r.OpensearchSettings, s["opensearchSettings"])
	setFromRaw(&r.GrafanaSettings, s["grafanaSettings"])
	setFromRaw(&r.GrafanaBasicAuthEnabled, s["grafanaBasicAuthEnabled"])
	r.NodeStates.State = null
	b := backupFields(d)
	setFromRaw(&r.BackupScheduleHour, b["backupScheduleHour"])
	setFromRaw(&r.BackupScheduleMinute, b["backupScheduleMinute"])
	setFromRaw(&r.LastBackupAt, b["lastBackupAt"])
	if d == nil {
		return
	}
	r.engineKnown, r.cacheUsers, r.cacheBackups = true, d.users, d.backups
	if len(d.components) > 0 {
		r.Endpoints.Data, r.Endpoints.State = endpointDicts(d.components), set
	}
	if d.version != nil && *d.version != "" {
		r.Version.Data, r.Version.State = *d.version, set
	}
	ipFilter := make([]any, len(d.ipFilter))
	for i, f := range d.ipFilter {
		ipFilter[i] = f
	}
	r.IpFilter.Data, r.IpFilter.State = ipFilter, set
	r.cacheRoutes = d.routes
	if len(d.nodeStates) > 0 {
		r.NodeStates.Data, r.NodeStates.State = nodeStateDicts(d.nodeStates), set
	}
	if m := d.maintenance; m != nil {
		r.maintenanceKnown, r.cacheUpdates = true, m.Updates
		r.MaintenanceDow.Data, r.MaintenanceDow.State = string(m.Dow), set
		r.MaintenanceTime.Data, r.MaintenanceTime.State = m.Time, set
	}
}

// setFromRaw fills a field from a computed value; nil or a nil value is null.
func setFromRaw[T any](field *plugin.TValue[T], d *llx.RawData) {
	if d == nil || d.Value == nil {
		var zero T
		field.Data, field.State = zero, plugin.StateIsSet|plugin.StateIsNull
		return
	}
	field.Data, field.State = d.Value.(T), plugin.StateIsSet
}

// engineSettingFields computes the engine settings fields from the detail,
// keyed by field name. Fields of another engine are absent, which reads as
// null.
func engineSettingFields(d *dbaasDetail) map[string]*llx.RawData {
	out := map[string]*llx.RawData{}
	if d == nil {
		return out
	}
	if k := d.kafka; k != nil {
		broker := k.broker
		if broker == nil {
			broker = &v3.JSONSchemaKafka{}
		}
		sr := k.schemaRegistry
		if sr == nil {
			sr = &v3.JSONSchemaSchemaRegistry{}
		}
		// The documented default of each flag is false.
		out["kafkaOauthbearerAllowUnverifiedAudience"] = llx.BoolData(ptrOr(broker.SaslOauthbearerAllowUnverifiedAudience, false))
		out["kafkaOauthbearerAllowUnverifiedIssuer"] = llx.BoolData(ptrOr(broker.SaslOauthbearerAllowUnverifiedIssuer, false))
		out["schemaRegistryOauthbearerAuthenticationEnabled"] = llx.BoolData(ptrOr(sr.SaslOauthbearerAuthenticationEnabled, false))
		out["schemaRegistryOauthbearerAuthorizationEnabled"] = llx.BoolData(ptrOr(sr.SaslOauthbearerAuthorizationEnabled, false))
		out["kafkaAuditLog"] = kafkaAuditLogData(broker.AuditLog)
		if a := k.authentication; a != nil {
			out["kafkaCertificateAuthenticationEnabled"] = llx.BoolDataPtr(a.Certificate)
			out["kafkaSaslAuthenticationEnabled"] = llx.BoolDataPtr(a.Sasl)
		}
		out["kafkaSettings"] = kafkaSettingsData(broker)
	}
	if m := d.mysql; m != nil {
		s := m.settings
		if s == nil {
			s = &v3.JSONSchemaMysql{}
		}
		out["mysqlAutomaticSpPrivileges"] = llx.BoolDataPtr(s.AutomaticSPPrivileges)
		// The API's minimum is 30, so 0 means the setting is unset.
		if s.MaxConnections > 0 {
			out["mysqlMaxConnections"] = llx.IntData(int64(s.MaxConnections))
		}
		// 0 is both the default and "no per-account limit".
		out["mysqlMaxUserConnections"] = llx.IntData(int64(s.MaxUserConnections))
		switch s.EventScheduler {
		case v3.JSONSchemaMysqlEventSchedulerON:
			out["mysqlEventSchedulerEnabled"] = llx.BoolData(true)
		case v3.JSONSchemaMysqlEventSchedulerOFF:
			out["mysqlEventSchedulerEnabled"] = llx.BoolData(false)
		}
		out["mysqlSettings"] = engineSettingsData(m.settings)
	}
	if p := d.pg; p != nil {
		out["pgSettings"] = engineSettingsData(p.server)
		out["pgbouncerSettings"] = engineSettingsData(p.pgbouncer)
		out["pgauditSettings"] = engineSettingsData(p.pgaudit)
	}
	if v := d.valkey; v != nil {
		out["valkeySettings"] = engineSettingsData(v)
		out["valkeySslEnabled"] = llx.BoolDataPtr(v.SSL)
	}
	out["opensearchSettings"] = engineSettingsData(d.opensearch)
	if g := d.grafana; g != nil {
		out["grafanaSettings"] = engineSettingsData(g)
		out["grafanaBasicAuthEnabled"] = llx.BoolDataPtr(g.AuthBasicEnabled)
	}
	return out
}

// credentialSettingKeys are the engine settings left out of the settings
// dicts wherever they appear: passwords and client secrets, the account names
// that go with them (an SMTP user name is an access key ID at some mail
// providers), and the endpoint URLs of a sign-in provider, which may carry
// credentials. Reviewed against egoscale v3.1.69; the test walks the SDK
// types and fails on a credential-shaped key this list does not cover.
var credentialSettingKeys = map[string]struct{}{
	"password":              {},
	"username":              {},
	"client_id":             {},
	"client_secret":         {},
	"auth_url":              {},
	"token_url":             {},
	"api_url":               {},
	"email_sender_password": {},
	"email_sender_username": {},
}

func isCredentialSettingKey(key string) bool {
	_, ok := credentialSettingKeys[strings.ToLower(key)]
	return ok
}

// engineSettingsData renders an engine's settings block as set on the
// service, keyed by its API names. Credentials are left out at every depth,
// and so are values the API did not report. A nil block is null. The SDK
// types hold most numbers as plain integers, so a setting at 0 reads the same
// as an unset one and is absent.
func engineSettingsData[T any](settings *T) *llx.RawData {
	if settings == nil {
		return llx.NilData
	}
	out := map[string]any{}
	raw, err := json.Marshal(settings)
	if err != nil {
		return llx.NilData
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return llx.NilData
	}
	return llx.DictData(wholeFloatsToInt(scrubSettings(out)))
}

// scrubSettings removes credential keys and null values, nested objects
// included.
func scrubSettings(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			if e == nil || isCredentialSettingKey(k) {
				delete(t, k)
				continue
			}
			t[k] = scrubSettings(e)
		}
	case []any:
		for i, e := range t {
			t[i] = scrubSettings(e)
		}
	}
	return v
}

// notificationDicts renders the notices of a service. None is an empty list.
func notificationDicts(notifications []v3.DBAASServiceNotification) []any {
	out := make([]any, 0, len(notifications))
	for _, n := range notifications {
		var metadata any
		if n.Metadata != nil {
			metadata = wholeFloatsToInt(jsonValue(n.Metadata))
		}
		out = append(out, map[string]any{
			"level":    string(n.Level),
			"type":     string(n.Type),
			"message":  n.Message,
			"metadata": metadata,
		})
	}
	return out
}

// jsonValue reduces a value to the types a dict holds (maps, lists, strings,
// numbers, booleans); a value that does not encode is null.
func jsonValue(v any) any {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

// nodeStateDicts renders the nodes of a service. role is null for an engine
// that reports none.
func nodeStateDicts(nodes []v3.DBAASNodeState) []any {
	out := make([]any, 0, len(nodes))
	for _, n := range nodes {
		var role any
		if n.Role != "" {
			role = string(n.Role)
		}
		out = append(out, map[string]any{
			"name":  n.Name,
			"state": string(n.State),
			"role":  role,
		})
	}
	return out
}

// dbaasAcls is the access control configuration of a service. Only OpenSearch
// and Kafka have one, each with its own GET operation.
type dbaasAcls struct {
	opensearch *v3.DBAASOpensearchAclConfig
	kafka      *v3.DBAASKafkaAcls
}

// fetchDbaasAcls reads the ACL configuration of an OpenSearch or Kafka
// service. Any other service type has none: it makes no call and returns nil.
func fetchDbaasAcls(c *v3.Client, serviceType, name string) (*dbaasAcls, string, error) {
	switch serviceType {
	case "opensearch":
		a, err := c.GetDBAASOpensearchAclConfig(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-opensearch-acl-config", err
		}
		if a == nil {
			a = &v3.DBAASOpensearchAclConfig{}
		}
		return &dbaasAcls{opensearch: a}, "", nil
	case "kafka":
		a, err := c.GetDBAASKafkaAclConfig(ctx(), name)
		if err != nil {
			return nil, "get-dbaas-kafka-acl-config", err
		}
		if a == nil {
			a = &v3.DBAASKafkaAcls{}
		}
		return &dbaasAcls{kafka: a}, "", nil
	}
	return nil, "", nil
}

// aclFields computes the ACL fields from the configuration, keyed by field
// name. Fields of another engine are absent, which reads as null: a service
// without ACLs must not read as one whose ACLs are off or empty.
func aclFields(a *dbaasAcls) map[string]*llx.RawData {
	out := map[string]*llx.RawData{}
	if a == nil {
		return out
	}
	if o := a.opensearch; o != nil {
		out["opensearchAclsEnabled"] = llx.BoolDataPtr(o.AclEnabled)
		out["opensearchExtendedAclsEnabled"] = llx.BoolDataPtr(o.ExtendedAclEnabled)
		// One entry per rule, so a rule is matched without a nested query.
		rules := []any{}
		for _, u := range o.Acls {
			for _, rule := range u.Rules {
				rules = append(rules, map[string]any{
					"username":   string(u.Username),
					"index":      rule.Index,
					"permission": stringOrNil(string(rule.Permission)).Value,
				})
			}
		}
		out["opensearchAcls"] = llx.ArrayData(rules, types.Dict)
	}
	if k := a.kafka; k != nil {
		topics := make([]any, 0, len(k.TopicAcl))
		for _, e := range k.TopicAcl {
			topics = append(topics, map[string]any{
				"id":         stringOrNil(string(e.ID)).Value,
				"username":   e.Username,
				"topic":      e.Topic,
				"permission": string(e.Permission),
			})
		}
		out["kafkaTopicAcls"] = llx.ArrayData(topics, types.Dict)
		registry := make([]any, 0, len(k.SchemaRegistryAcl))
		for _, e := range k.SchemaRegistryAcl {
			registry = append(registry, map[string]any{
				"id":         stringOrNil(string(e.ID)).Value,
				"username":   e.Username,
				"resource":   e.Resource,
				"permission": string(e.Permission),
			})
		}
		out["kafkaSchemaRegistryAcls"] = llx.ArrayData(registry, types.Dict)
	}
	return out
}

// aclField reads the ACL configuration once and returns the named field; nil
// for a field the service type does not have.
func (r *mqlExoscaleDbaasService) aclField(name string) (*llx.RawData, error) {
	r.aclLock.Lock()
	defer r.aclLock.Unlock()
	if !r.aclDone {
		r.aclDone = true
		r.cacheAcls, r.aclErr = r.fetchAclFields()
	}
	if r.aclErr != nil {
		return nil, r.aclErr
	}
	return r.cacheAcls[name], nil
}

func (r *mqlExoscaleDbaasService) fetchAclFields() (map[string]*llx.RawData, error) {
	if !dbaasTypeHasAcls(r.Type.Data) {
		return aclFields(nil), nil
	}
	z, ok, err := zoneByName(r.MqlRuntime, r.Zone.Data)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("exoscale.dbaas.service %s: zone %q is not queried by this connection", r.Name.Data, r.Zone.Data)
	}
	a, op, err := fetchDbaasAcls(conn(r.MqlRuntime).ZoneClient(z), r.Type.Data, r.Name.Data)
	if err != nil {
		return nil, classifyError(err, op)
	}
	return aclFields(a), nil
}

// dbaasTypeHasAcls reports the service types with an ACL configuration.
func dbaasTypeHasAcls(serviceType string) bool {
	return serviceType == "opensearch" || serviceType == "kafka"
}

func (r *mqlExoscaleDbaasService) opensearchAclsEnabled() (bool, error) {
	d, err := r.aclField("opensearchAclsEnabled")
	if err != nil {
		return false, err
	}
	setFromRaw(&r.OpensearchAclsEnabled, d)
	return r.OpensearchAclsEnabled.Data, nil
}

func (r *mqlExoscaleDbaasService) opensearchExtendedAclsEnabled() (bool, error) {
	d, err := r.aclField("opensearchExtendedAclsEnabled")
	if err != nil {
		return false, err
	}
	setFromRaw(&r.OpensearchExtendedAclsEnabled, d)
	return r.OpensearchExtendedAclsEnabled.Data, nil
}

func (r *mqlExoscaleDbaasService) opensearchAcls() ([]any, error) {
	d, err := r.aclField("opensearchAcls")
	if err != nil {
		return nil, err
	}
	setFromRaw(&r.OpensearchAcls, d)
	return r.OpensearchAcls.Data, nil
}

func (r *mqlExoscaleDbaasService) kafkaTopicAcls() ([]any, error) {
	d, err := r.aclField("kafkaTopicAcls")
	if err != nil {
		return nil, err
	}
	setFromRaw(&r.KafkaTopicAcls, d)
	return r.KafkaTopicAcls.Data, nil
}

func (r *mqlExoscaleDbaasService) kafkaSchemaRegistryAcls() ([]any, error) {
	d, err := r.aclField("kafkaSchemaRegistryAcls")
	if err != nil {
		return nil, err
	}
	setFromRaw(&r.KafkaSchemaRegistryAcls, d)
	return r.KafkaSchemaRegistryAcls.Data, nil
}

func dbaasPendingUpdateArgs(serviceID string, index int, u v3.DBAASServiceUpdate) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		// An update has no identifier of its own.
		"__id":            llx.StringData(fmt.Sprintf("%s/pendingUpdate/%d", serviceID, index)),
		"description":     llx.StringData(u.Description),
		"deadlineAt":      timeData(u.Deadline),
		"earliestStartAt": timeData(u.StartAfter),
		"startAt":         timeData(u.StartAT),
	}
}

func (r *mqlExoscaleDbaasService) pendingUpdates() ([]any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	if !r.maintenanceKnown {
		r.PendingUpdates.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	id := dbaasMqlID(r.Zone.Data, r.Name.Data)
	out := make([]any, 0, len(r.cacheUpdates))
	for i, u := range r.cacheUpdates {
		res, err := CreateResource(r.MqlRuntime, "exoscale.dbaas.service.pendingUpdate", dbaasPendingUpdateArgs(id, i, u))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlExoscaleDbaasService) nodeStates() ([]any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	return r.NodeStates.Data, nil
}

// backupFields computes the backup schedule and the time of the most recent
// backup from the detail, keyed by field name. An absent key reads as null.
func backupFields(d *dbaasDetail) map[string]*llx.RawData {
	out := map[string]*llx.RawData{}
	if d == nil {
		return out
	}
	if s := d.backupSchedule; s != nil {
		out["backupScheduleHour"] = llx.IntData(s.hour)
		out["backupScheduleMinute"] = llx.IntData(s.minute)
	}
	var last time.Time
	for _, b := range d.backups {
		if b.BackupTime.After(last) {
			last = b.BackupTime
		}
	}
	out["lastBackupAt"] = timeData(last)
	return out
}

// dbaasUserArgs renders a user as the fields of exoscale.dbaas.service.user.
// A value the engine does not report is null.
func dbaasUserArgs(serviceID string, u dbaasUser) map[string]*llx.RawData {
	accessControl := llx.NilData
	if a := u.accessControl; a != nil {
		accessControl = llx.DictData(map[string]any{
			"categories": stringArrayData(a.Categories).Value,
			"commands":   stringArrayData(a.Commands).Value,
			"keys":       stringArrayData(a.Keys).Value,
			"channels":   stringArrayData(a.Channels).Value,
		})
	}
	return map[string]*llx.RawData{
		"__id":                       llx.StringData(serviceID + "/user/" + u.name),
		"name":                       llx.StringData(u.name),
		"type":                       stringOrNil(u.userType),
		"replicationAllowed":         llx.BoolDataPtr(u.replicationAllowed),
		"authenticationPlugin":       stringOrNil(u.authenticationPlugin),
		"accessCertificateExpiresAt": timeData(u.accessCertExpiry),
		"accessControl":              accessControl,
	}
}

func dbaasBackupArgs(serviceID string, b v3.DBAASServiceBackup) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":          llx.StringData(serviceID + "/backup/" + b.BackupName),
		"name":          llx.StringData(b.BackupName),
		"createdAt":     timeData(b.BackupTime),
		"dataSizeBytes": llx.IntData(b.DataSize),
	}
}

func stringOrNil(s string) *llx.RawData {
	if s == "" {
		return llx.NilData
	}
	return llx.StringData(s)
}

func (r *mqlExoscaleDbaasService) users() ([]any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	if !r.engineKnown {
		r.Users.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	id := dbaasMqlID(r.Zone.Data, r.Name.Data)
	out := make([]any, 0, len(r.cacheUsers))
	for _, u := range r.cacheUsers {
		res, err := CreateResource(r.MqlRuntime, "exoscale.dbaas.service.user", dbaasUserArgs(id, u))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlExoscaleDbaasService) backups() ([]any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	if !r.engineKnown {
		r.Backups.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	id := dbaasMqlID(r.Zone.Data, r.Name.Data)
	out := make([]any, 0, len(r.cacheBackups))
	for _, b := range r.cacheBackups {
		res, err := CreateResource(r.MqlRuntime, "exoscale.dbaas.service.backup", dbaasBackupArgs(id, b))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlExoscaleDbaasService) kafkaCertificateAuthenticationEnabled() (bool, error) {
	if err := r.loadDetail(); err != nil {
		return false, err
	}
	return r.KafkaCertificateAuthenticationEnabled.Data, nil
}

func (r *mqlExoscaleDbaasService) kafkaSaslAuthenticationEnabled() (bool, error) {
	if err := r.loadDetail(); err != nil {
		return false, err
	}
	return r.KafkaSaslAuthenticationEnabled.Data, nil
}

func (r *mqlExoscaleDbaasService) backupScheduleHour() (int64, error) {
	if err := r.loadDetail(); err != nil {
		return 0, err
	}
	return r.BackupScheduleHour.Data, nil
}

func (r *mqlExoscaleDbaasService) backupScheduleMinute() (int64, error) {
	if err := r.loadDetail(); err != nil {
		return 0, err
	}
	return r.BackupScheduleMinute.Data, nil
}

func (r *mqlExoscaleDbaasService) lastBackupAt() (*time.Time, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	return r.LastBackupAt.Data, nil
}

func ptrOr[T any](p *T, def T) T {
	if p == nil {
		return def
	}
	return *p
}

// kafkaAuditLogData renders the audit log configuration; absent means audit
// logging is off, which is null.
func kafkaAuditLogData(a *v3.JSONSchemaKafkaAuditLog) *llx.RawData {
	if a == nil {
		return llx.NilData
	}
	var includeDenials, period any
	if a.IncludeDenials != nil {
		includeDenials = *a.IncludeDenials
	}
	if a.AggregationPeriodSec > 0 {
		period = int64(a.AggregationPeriodSec)
	}
	return llx.DictData(map[string]any{
		"recordType":               string(a.RecordType),
		"groupBy":                  string(a.GroupBy),
		"includeDenials":           includeDenials,
		"aggregationPeriodSeconds": period,
	})
}

// kafkaSettingsJWKSKey is left out of kafkaSettings: it is an outbound URL,
// which may carry credentials.
const kafkaSettingsJWKSKey = "sasl_oauthbearer_jwks_endpoint_url"

// kafkaSettingsData renders the broker settings as set on the service, keyed
// by their API names. Whole numbers are integers rather than JSON floats.
func kafkaSettingsData(k *v3.JSONSchemaKafka) *llx.RawData {
	out := map[string]any{}
	raw, err := json.Marshal(k)
	if err == nil {
		_ = json.Unmarshal(raw, &out)
	}
	delete(out, kafkaSettingsJWKSKey)
	return llx.DictData(wholeFloatsToInt(out))
}

func wholeFloatsToInt(v any) any {
	switch t := v.(type) {
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1<<53 {
			return int64(t)
		}
		return t
	case map[string]any:
		for k, e := range t {
			t[k] = wholeFloatsToInt(e)
		}
		return t
	case []any:
		for i, e := range t {
			t[i] = wholeFloatsToInt(e)
		}
		return t
	}
	return v
}

func (r *mqlExoscaleDbaasService) kafkaOauthbearerAllowUnverifiedAudience() (bool, error) {
	if err := r.loadDetail(); err != nil {
		return false, err
	}
	return r.KafkaOauthbearerAllowUnverifiedAudience.Data, nil
}

func (r *mqlExoscaleDbaasService) kafkaOauthbearerAllowUnverifiedIssuer() (bool, error) {
	if err := r.loadDetail(); err != nil {
		return false, err
	}
	return r.KafkaOauthbearerAllowUnverifiedIssuer.Data, nil
}

func (r *mqlExoscaleDbaasService) kafkaAuditLog() (any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	return r.KafkaAuditLog.Data, nil
}

func (r *mqlExoscaleDbaasService) kafkaSettings() (any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	return r.KafkaSettings.Data, nil
}

func (r *mqlExoscaleDbaasService) schemaRegistryOauthbearerAuthenticationEnabled() (bool, error) {
	if err := r.loadDetail(); err != nil {
		return false, err
	}
	return r.SchemaRegistryOauthbearerAuthenticationEnabled.Data, nil
}

func (r *mqlExoscaleDbaasService) schemaRegistryOauthbearerAuthorizationEnabled() (bool, error) {
	if err := r.loadDetail(); err != nil {
		return false, err
	}
	return r.SchemaRegistryOauthbearerAuthorizationEnabled.Data, nil
}

func (r *mqlExoscaleDbaasService) mysqlAutomaticSpPrivileges() (bool, error) {
	if err := r.loadDetail(); err != nil {
		return false, err
	}
	return r.MysqlAutomaticSpPrivileges.Data, nil
}

func (r *mqlExoscaleDbaasService) mysqlMaxConnections() (int64, error) {
	if err := r.loadDetail(); err != nil {
		return 0, err
	}
	return r.MysqlMaxConnections.Data, nil
}

func (r *mqlExoscaleDbaasService) mysqlMaxUserConnections() (int64, error) {
	if err := r.loadDetail(); err != nil {
		return 0, err
	}
	return r.MysqlMaxUserConnections.Data, nil
}

func (r *mqlExoscaleDbaasService) mysqlEventSchedulerEnabled() (bool, error) {
	if err := r.loadDetail(); err != nil {
		return false, err
	}
	return r.MysqlEventSchedulerEnabled.Data, nil
}

func (r *mqlExoscaleDbaasService) pgSettings() (any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	return r.PgSettings.Data, nil
}

func (r *mqlExoscaleDbaasService) pgbouncerSettings() (any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	return r.PgbouncerSettings.Data, nil
}

func (r *mqlExoscaleDbaasService) pgauditSettings() (any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	return r.PgauditSettings.Data, nil
}

func (r *mqlExoscaleDbaasService) mysqlSettings() (any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	return r.MysqlSettings.Data, nil
}

func (r *mqlExoscaleDbaasService) valkeySettings() (any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	return r.ValkeySettings.Data, nil
}

func (r *mqlExoscaleDbaasService) valkeySslEnabled() (bool, error) {
	if err := r.loadDetail(); err != nil {
		return false, err
	}
	return r.ValkeySslEnabled.Data, nil
}

func (r *mqlExoscaleDbaasService) opensearchSettings() (any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	return r.OpensearchSettings.Data, nil
}

func (r *mqlExoscaleDbaasService) grafanaSettings() (any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	return r.GrafanaSettings.Data, nil
}

func (r *mqlExoscaleDbaasService) grafanaBasicAuthEnabled() (bool, error) {
	if err := r.loadDetail(); err != nil {
		return false, err
	}
	return r.GrafanaBasicAuthEnabled.Data, nil
}

func (r *mqlExoscaleDbaasService) version() (string, error) {
	if err := r.loadDetail(); err != nil {
		return "", err
	}
	return r.Version.Data, nil
}

func (r *mqlExoscaleDbaasService) ipFilter() ([]any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	return r.IpFilter.Data, nil
}

func (r *mqlExoscaleDbaasService) endpoints() ([]any, error) {
	if err := r.loadDetail(); err != nil {
		return nil, err
	}
	return r.Endpoints.Data, nil
}

func (r *mqlExoscaleDbaasService) organization() (*mqlExoscaleOrganization, error) {
	return organizationResource(r.MqlRuntime)
}

func (r *mqlExoscaleDbaasService) maintenanceDow() (string, error) {
	if err := r.loadDetail(); err != nil {
		return "", err
	}
	return r.MaintenanceDow.Data, nil
}

func (r *mqlExoscaleDbaasService) maintenanceTime() (string, error) {
	if err := r.loadDetail(); err != nil {
		return "", err
	}
	return r.MaintenanceTime.Data, nil
}

// dbaasCaCertificate is the organization's DBaaS certificate authority.
// GetDBAASCACertificate takes no zone or service, so one call answers for
// every service. An empty answer is null.
func (r *mqlExoscale) dbaasCaCertificate() (plugin.Resource, error) {
	caPem, err := fetchDbaasCaPem(conn(r.MqlRuntime).Client())
	if err != nil {
		return nil, err
	}
	if caPem == "" {
		nullResource(&r.DbaasCaCertificate)
		return nil, nil
	}
	cert, err := parseFirstCertificate(r.MqlRuntime, caPem)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		nullResource(&r.DbaasCaCertificate)
		return nil, nil
	}
	return cert, nil
}

// caCertificate reads the organization's CA through the root, so every
// service shares one API call.
func (r *mqlExoscaleDbaasService) caCertificate() (plugin.Resource, error) {
	org, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	ca := org.GetDbaasCaCertificate()
	if ca.Error != nil {
		return nil, ca.Error
	}
	if ca.IsNull() || ca.Data == nil {
		nullResource(&r.CaCertificate)
		return nil, nil
	}
	return ca.Data, nil
}

// fetchDbaasCaPem returns the CERTIFICATE blocks of the organization's DBaaS
// CA, or "" when the API returns none.
func fetchDbaasCaPem(c *v3.Client) (string, error) {
	res, err := c.GetDBAASCACertificate(ctx())
	if err != nil {
		return "", classifyError(err, "get-dbaas-ca-certificate")
	}
	if res == nil {
		return "", nil
	}
	return certificatePEMBlocks(res.Certificate), nil
}

// certificatePEMBlocks keeps only the CERTIFICATE blocks of a PEM string, so
// no other block (a key, a CRL) reaches the certificate parser. A value with
// text but no PEM block is returned trimmed, so the parser reports it as
// malformed instead of it reading as no certificate.
func certificatePEMBlocks(s string) string {
	rest := []byte(strings.TrimSpace(s))
	if len(rest) == 0 {
		return ""
	}
	var out strings.Builder
	found := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		found = true
		if block.Type == "CERTIFICATE" {
			out.Write(pem.EncodeToMemory(block))
		}
	}
	if !found {
		return strings.TrimSpace(s)
	}
	return out.String()
}

// parseFirstCertificate parses PEM into the network provider's certificate
// resource and returns the first certificate, or nil when there is none. A
// value that does not parse fails with the network provider's parse error.
func parseFirstCertificate(runtime *plugin.Runtime, certPem string) (plugin.Resource, error) {
	certs, err := runtime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(certPem),
	})
	if err != nil {
		return nil, err
	}
	list, err := runtime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	if list.Error != nil {
		return nil, list.Error
	}
	items, ok := list.Value.([]any)
	if !ok {
		return nil, errors.New("unexpected certificate list type")
	}
	if len(items) == 0 {
		return nil, nil
	}
	res, ok := items[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return res, nil
}
