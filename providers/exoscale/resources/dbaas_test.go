// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	v3 "github.com/exoscale/egoscale/v3"
	"github.com/exoscale/egoscale/v3/credentials"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestDbaasApplyDetail(t *testing.T) {
	r := &mqlExoscaleDbaasService{}
	r.applyDetail(&dbaasDetail{
		version:     new("16"),
		ipFilter:    []string{"0.0.0.0/0"},
		maintenance: &v3.DBAASServiceMaintenance{Dow: "sunday", Time: "02:00:00"},
	})
	assert.Equal(t, "16", r.Version.Data)
	assert.Equal(t, []any{"0.0.0.0/0"}, r.IpFilter.Data)
	assert.Equal(t, "sunday", r.MaintenanceDow.Data)
	assert.Equal(t, "02:00:00", r.MaintenanceTime.Data)
	assert.False(t, r.Version.IsNull())
}

func TestDbaasApplyDetailAbsentValues(t *testing.T) {
	// Thanos has no version; an empty ip filter is an answer (no access), not
	// a missing one.
	r := &mqlExoscaleDbaasService{}
	r.applyDetail(&dbaasDetail{ipFilter: nil})
	assert.True(t, r.Version.IsNull())
	assert.False(t, r.IpFilter.IsNull())
	assert.Equal(t, []any{}, r.IpFilter.Data)
	assert.True(t, r.MaintenanceDow.IsNull())

	// An engine the provider does not know leaves everything null.
	r = &mqlExoscaleDbaasService{}
	r.applyDetail(nil)
	assert.True(t, r.IpFilter.IsNull())
	assert.True(t, r.Version.IsNull())
}

// Synthetic: a PostgreSQL service with a public primary and a private
// replica, and a Valkey component that reports plaintext.
func TestDbaasEndpoints(t *testing.T) {
	plain := false
	d := newDbaasDetail(nil, nil, nil, []dbaasComponent{
		{component: "pg", host: "db-a.example.com", port: 21699, route: "dynamic", usage: "primary"},
		{component: "pg", host: "replica-db-a.example.com", port: 21699, route: "private", usage: "replica"},
		{component: "valkey", host: "cache.example.com", port: 6379, route: "public", usage: "primary", ssl: &plain},
	})
	assert.Equal(t, []string{"dynamic", "private", "public"}, d.routes)

	r := &mqlExoscaleDbaasService{}
	r.applyDetail(d)
	require.False(t, r.Endpoints.IsNull())
	require.Len(t, r.Endpoints.Data, 3)
	assert.Equal(t, map[string]any{
		"component":                 "pg",
		"host":                      "db-a.example.com",
		"port":                      int64(21699),
		"route":                     "dynamic",
		"usage":                     "primary",
		"ssl":                       nil,
		"kafkaAuthenticationMethod": "",
	}, r.Endpoints.Data[0])
	assert.Equal(t, false, r.Endpoints.Data[2].(map[string]any)["ssl"])

	// No components reported: endpoints and routes are unknown.
	d = newDbaasDetail(nil, nil, nil, nil)
	assert.Nil(t, d.routes)
	r = &mqlExoscaleDbaasService{}
	r.applyDetail(d)
	assert.True(t, r.Endpoints.IsNull())
}

// Synthetic: the Kafka component conversion keeps the authentication method.
func TestMapComponents(t *testing.T) {
	got := mapComponents([]v3.DBAASServiceKafkaComponents{{Component: "kafka", Host: "k.example.com", Port: 9092, Route: "public", Usage: "primary", KafkaAuthenticationMethod: "sasl"}},
		func(c v3.DBAASServiceKafkaComponents) dbaasComponent {
			return dbaasComponent{component: c.Component, host: c.Host, port: c.Port, route: string(c.Route), usage: string(c.Usage), kafkaAuth: string(c.KafkaAuthenticationMethod)}
		})
	require.Len(t, got, 1)
	assert.Equal(t, "sasl", endpointDicts(got)[0].(map[string]any)["kafkaAuthenticationMethod"])
	assert.Nil(t, mapComponents([]v3.DBAASServicePGComponents{}, func(v3.DBAASServicePGComponents) dbaasComponent { return dbaasComponent{} }))
}

//go:fix inline
func strPtr(s string) *string { return new(s) }

// Synthetic: a self-signed ECDSA P-256 CA generated with openssl for these
// tests (CN "Synthetic DBaaS CA"); no Exoscale organization was read.
const syntheticDbaasCaPem = `-----BEGIN CERTIFICATE-----
MIIBbjCCARSgAwIBAgIUJ6rftNM6djIjlKze6CtNn9VD2eQwCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSU3ludGhldGljIERCYWFTIENBMB4XDTI2MTIxMDA0NDQxMFoX
DTM2MTIwNzA0NDQxMFowHTEbMBkGA1UEAwwSU3ludGhldGljIERCYWFTIENBMFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdm1O/VBZg7t88vcYSY7dk4BahZ5/n/yI
KGlvNTxJ2c+dbHdljZ9vDcLQTQju9kw+RYeHYR2jhFXP+ccT1qdFe6MyMDAwHQYD
VR0OBBYEFCClVVL+Qp7hUY8Xhg7Y978Ym4mIMA8GA1UdEwEB/wQFMAMBAf8wCgYI
KoZIzj0EAwIDSAAwRQIgDSeqKN+RPKKGOGuaxIOxEG5syg9vZ7qVFSYYiKFXYMYC
IQDMsn4ZEjUDv1w+/KwZulv0Nwj/h8UQr1We0A2DOMOilg==
-----END CERTIFICATE-----
`

// Synthetic: the public key of the CA above, as a non-certificate block.
const syntheticPublicKeyPem = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdm1O/VBZg7t88vcYSY7dk4BahZ5/
n/yIKGlvNTxJ2c+dbHdljZ9vDcLQTQju9kw+RYeHYR2jhFXP+ccT1qdFew==
-----END PUBLIC KEY-----
`

func TestCertificatePEMBlocks(t *testing.T) {
	t.Run("certificate passes through", func(t *testing.T) {
		// Synthetic: the shape the API documents, one PEM certificate.
		assert.Equal(t, syntheticDbaasCaPem, certificatePEMBlocks(syntheticDbaasCaPem))
	})
	t.Run("other blocks are dropped", func(t *testing.T) {
		// Synthetic: a bundle with a non-certificate block on either side.
		in := syntheticPublicKeyPem + syntheticDbaasCaPem + syntheticPublicKeyPem
		assert.Equal(t, syntheticDbaasCaPem, certificatePEMBlocks(in))
	})
	t.Run("empty is empty", func(t *testing.T) {
		// Synthetic: no certificate in the answer must read as null.
		assert.Equal(t, "", certificatePEMBlocks(""))
		assert.Equal(t, "", certificatePEMBlocks(" \n\t"))
	})
	t.Run("text without a PEM block is kept", func(t *testing.T) {
		// Synthetic: a damaged value goes on to the parser, which reports it,
		// rather than reading as no certificate.
		assert.Equal(t, "not a certificate", certificatePEMBlocks(" not a certificate\n"))
	})
}

// dbaasCaClient returns an SDK client whose endpoint answers every request
// with status and body, and records the path it was asked for.
func dbaasCaClient(t *testing.T, status int, body string, path *string) *v3.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*path = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c, err := v3.NewClient(credentials.NewStaticCredentials("EXOtest", "secret"),
		v3.ClientOptWithEndpoint(v3.Endpoint(srv.URL)),
		v3.ClientOptWithHTTPClient(srv.Client()))
	require.NoError(t, err)
	return c
}

func TestFetchDbaasCaPem(t *testing.T) {
	t.Run("certificate", func(t *testing.T) {
		// Synthetic: GetDBAASCACertificateResponse as egoscale v3 decodes it.
		var path string
		body := `{"certificate":"` + strings.ReplaceAll(syntheticDbaasCaPem, "\n", `\n`) + `"}`
		got, err := fetchDbaasCaPem(dbaasCaClient(t, 200, body, &path))
		require.NoError(t, err)
		assert.Equal(t, syntheticDbaasCaPem, got)
		assert.Equal(t, "/dbaas-ca-certificate", path)
	})
	t.Run("absent certificate", func(t *testing.T) {
		// Synthetic: an answer without the certificate field.
		var path string
		got, err := fetchDbaasCaPem(dbaasCaClient(t, 200, `{}`, &path))
		require.NoError(t, err)
		assert.Equal(t, "", got)
	})
	t.Run("refusal is an error", func(t *testing.T) {
		// Synthetic: an API key whose IAM policy denies the operation.
		var path string
		_, err := fetchDbaasCaPem(dbaasCaClient(t, 403, `{"message":"Forbidden by IAM policy"}`, &path))
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	})
}

// Synthetic: a Kafka service record as the API encodes it; no live service
// was read.
func TestEngineSettingFieldsKafka(t *testing.T) {
	var s v3.DBAASServiceKafka
	require.NoError(t, json.Unmarshal([]byte(`{
		"kafka-settings": {
			"sasl_oauthbearer_allow_unverified_audience": true,
			"sasl_oauthbearer_jwks_endpoint_url": "https://user:secret@idp.example.com/jwks",
			"min_insync_replicas": 2,
			"log-cleanup-and-compaction": {"log_cleaner_min_cleanable_ratio": 0.5},
			"audit_log": {"record_type": "user_operations", "group_by": "user_and_ip", "include_denials": true, "aggregation_period_sec": 60}
		},
		"schema-registry-settings": {"sasl_oauthbearer_authorization_enabled": true}
	}`), &s))
	f := engineSettingFields(&dbaasDetail{kafka: &kafkaEngineSettings{broker: s.KafkaSettings, schemaRegistry: s.SchemaRegistrySettings}})

	assert.Equal(t, true, f["kafkaOauthbearerAllowUnverifiedAudience"].Value)
	// Unset flags report their documented default.
	assert.Equal(t, false, f["kafkaOauthbearerAllowUnverifiedIssuer"].Value)
	assert.Equal(t, false, f["schemaRegistryOauthbearerAuthenticationEnabled"].Value)
	assert.Equal(t, true, f["schemaRegistryOauthbearerAuthorizationEnabled"].Value)
	assert.Equal(t, map[string]any{
		"recordType":               "user_operations",
		"groupBy":                  "user_and_ip",
		"includeDenials":           true,
		"aggregationPeriodSeconds": int64(60),
	}, f["kafkaAuditLog"].Value)

	settings := f["kafkaSettings"].Value.(map[string]any)
	assert.Equal(t, int64(2), settings["min_insync_replicas"])
	// Fractions stay floats, nested objects included.
	assert.Equal(t, 0.5, settings["log-cleanup-and-compaction"].(map[string]any)["log_cleaner_min_cleanable_ratio"])
	assert.Equal(t, true, settings["sasl_oauthbearer_allow_unverified_audience"])
	assert.NotContains(t, settings, "sasl_oauthbearer_jwks_endpoint_url")
	// Settings left at their default are absent, not zero.
	assert.NotContains(t, settings, "num_partitions")

	// MySQL fields are absent for Kafka, which reads as null.
	assert.Nil(t, f["mysqlMaxUserConnections"])
}

// Synthetic: a Kafka service with no settings block at all.
func TestEngineSettingFieldsKafkaUnset(t *testing.T) {
	f := engineSettingFields(&dbaasDetail{kafka: &kafkaEngineSettings{}})
	assert.Equal(t, false, f["kafkaOauthbearerAllowUnverifiedAudience"].Value)
	assert.Nil(t, f["kafkaAuditLog"].Value)
	assert.Equal(t, map[string]any{}, f["kafkaSettings"].Value)
}

// Synthetic: MySQL settings as the API encodes them.
func TestEngineSettingFieldsMysql(t *testing.T) {
	var s v3.DBAASServiceMysql
	require.NoError(t, json.Unmarshal([]byte(`{"mysql-settings": {
		"automatic_sp_privileges": false, "max_connections": 200, "max_user_connections": 50, "event_scheduler": "OFF"
	}}`), &s))
	f := engineSettingFields(&dbaasDetail{mysql: &mysqlEngineSettings{settings: s.MysqlSettings}})
	assert.Equal(t, false, f["mysqlAutomaticSpPrivileges"].Value)
	assert.Equal(t, int64(200), f["mysqlMaxConnections"].Value)
	assert.Equal(t, int64(50), f["mysqlMaxUserConnections"].Value)
	assert.Equal(t, false, f["mysqlEventSchedulerEnabled"].Value)
	assert.Nil(t, f["kafkaSettings"])

	f = engineSettingFields(&dbaasDetail{mysql: &mysqlEngineSettings{settings: &v3.JSONSchemaMysql{EventScheduler: "ON"}}})
	assert.Equal(t, true, f["mysqlEventSchedulerEnabled"].Value)
}

// Synthetic: a MySQL service with no settings block.
func TestEngineSettingFieldsMysqlUnset(t *testing.T) {
	f := engineSettingFields(&dbaasDetail{mysql: &mysqlEngineSettings{}})
	assert.Nil(t, f["mysqlAutomaticSpPrivileges"].Value)
	assert.Nil(t, f["mysqlMaxConnections"])
	assert.Nil(t, f["mysqlEventSchedulerEnabled"])
	// The documented default: no per-account limit.
	assert.Equal(t, int64(0), f["mysqlMaxUserConnections"].Value)
}

func TestDbaasApplyDetailEngineFieldsNullForOtherEngines(t *testing.T) {
	r := &mqlExoscaleDbaasService{}
	r.applyDetail(&dbaasDetail{ipFilter: []string{}})
	assert.True(t, r.KafkaOauthbearerAllowUnverifiedAudience.IsNull())
	assert.True(t, r.KafkaSettings.IsNull())
	assert.True(t, r.MysqlMaxUserConnections.IsNull())

	r = &mqlExoscaleDbaasService{}
	r.applyDetail(&dbaasDetail{ipFilter: []string{}, kafka: &kafkaEngineSettings{}})
	assert.False(t, r.KafkaOauthbearerAllowUnverifiedAudience.IsNull())
	assert.False(t, r.KafkaOauthbearerAllowUnverifiedAudience.Data)
	assert.True(t, r.KafkaAuditLog.IsNull())
}

// Synthetic: a PostgreSQL service record as the API encodes it, with a
// replication user, two backups out of order and a backup schedule; no live
// service was read.
func TestFetchDbaasDetailPGUsersAndBackups(t *testing.T) {
	var path string
	d, _, err := fetchDbaasDetail(dbaasCaClient(t, 200, `{
		"name": "db-a", "type": "pg", "version": "16",
		"backup-schedule": {"backup-hour": 3, "backup-minute": 45},
		"backups": [
			{"backup-name": "2026-12-02_03-45_0.00000000.pghoard", "backup-time": "2026-12-02T03:45:10Z", "data-size": 2048},
			{"backup-name": "2026-12-01_03-45_0.00000000.pghoard", "backup-time": "2026-12-01T03:45:07Z", "data-size": 1024}
		],
		"users": [
			{"username": "avnadmin", "type": "primary", "password": "synthetic-secret", "allow-replication": true},
			{"username": "app", "type": "normal", "allow-replication": false},
			{"username": "legacy", "type": "normal"}
		]
	}`, &path), "pg", "db-a")
	require.NoError(t, err)
	assert.Equal(t, "/dbaas-postgres/db-a", path)

	require.Len(t, d.users, 3)
	admin := dbaasUserArgs("svc", d.users[0])
	assert.Equal(t, "svc/user/avnadmin", admin["__id"].Value)
	assert.Equal(t, "avnadmin", admin["name"].Value)
	assert.Equal(t, "primary", admin["type"].Value)
	assert.Equal(t, true, admin["replicationAllowed"].Value)
	assert.Equal(t, false, dbaasUserArgs("svc", d.users[1])["replicationAllowed"].Value)
	// An absent flag is null, not false.
	assert.Nil(t, dbaasUserArgs("svc", d.users[2])["replicationAllowed"].Value)
	// Fields of other engines are null.
	assert.Nil(t, admin["authenticationPlugin"].Value)
	assert.Nil(t, admin["accessCertificateExpiresAt"].Value)
	assert.Nil(t, admin["accessControl"].Value)
	// The password is not among the fields.
	for k, v := range admin {
		assert.NotEqual(t, "synthetic-secret", v.Value, k)
	}

	require.Len(t, d.backups, 2)
	b := dbaasBackupArgs("svc", d.backups[1])
	assert.Equal(t, "svc/backup/2026-12-01_03-45_0.00000000.pghoard", b["__id"].Value)
	assert.Equal(t, "2026-12-01_03-45_0.00000000.pghoard", b["name"].Value)
	assert.Equal(t, int64(1024), b["dataSizeBytes"].Value)
	assert.True(t, time.Date(2026, 12, 1, 3, 45, 7, 0, time.UTC).Equal(*b["createdAt"].Value.(*time.Time)))

	f := backupFields(d)
	assert.Equal(t, int64(3), f["backupScheduleHour"].Value)
	assert.Equal(t, int64(45), f["backupScheduleMinute"].Value)
	// The most recent backup, whatever the order of the list.
	assert.True(t, time.Date(2026, 12, 2, 3, 45, 10, 0, time.UTC).Equal(*f["lastBackupAt"].Value.(*time.Time)))
}

// Synthetic: a MySQL service with one user on each authentication plugin and
// a schedule at midnight.
func TestFetchDbaasDetailMysqlUsers(t *testing.T) {
	var path string
	d, _, err := fetchDbaasDetail(dbaasCaClient(t, 200, `{
		"name": "db-b", "type": "mysql", "version": "8",
		"backup-schedule": {"backup-hour": 0, "backup-minute": 0},
		"users": [
			{"username": "avnadmin", "type": "primary", "authentication": "caching_sha2_password", "password": "synthetic-secret"},
			{"username": "old", "type": "normal", "authentication": "mysql_native_password"}
		]
	}`, &path), "mysql", "db-b")
	require.NoError(t, err)
	assert.Equal(t, "/dbaas-mysql/db-b", path)
	require.Len(t, d.users, 2)
	assert.Equal(t, "caching_sha2_password", dbaasUserArgs("svc", d.users[0])["authenticationPlugin"].Value)
	assert.Equal(t, "mysql_native_password", dbaasUserArgs("svc", d.users[1])["authenticationPlugin"].Value)
	assert.Nil(t, dbaasUserArgs("svc", d.users[0])["replicationAllowed"].Value)

	f := backupFields(d)
	// A schedule at 00:00 is a schedule, not an absent one.
	require.NotNil(t, f["backupScheduleHour"])
	assert.Equal(t, int64(0), f["backupScheduleHour"].Value)
	assert.Equal(t, int64(0), f["backupScheduleMinute"].Value)
	// No backups: the list is empty and there is no last backup.
	assert.Empty(t, d.backups)
	assert.Nil(t, f["lastBackupAt"].Value)
}

// Synthetic: a Kafka service with SASL on, certificate authentication off
// and a user holding an access certificate.
func TestFetchDbaasDetailKafkaUsers(t *testing.T) {
	var path string
	d, _, err := fetchDbaasDetail(dbaasCaClient(t, 200, `{
		"name": "k-a", "type": "kafka", "version": "3.8",
		"authentication-methods": {"certificate": false, "sasl": true},
		"users": [
			{"username": "avnadmin", "type": "primary", "password": "synthetic-secret",
			 "access-key": "synthetic-key", "access-cert": "synthetic-cert", "access-cert-expiry": "2028-03-01T00:00:00Z"},
			{"username": "consumer", "type": "normal"}
		]
	}`, &path), "kafka", "k-a")
	require.NoError(t, err)
	assert.Equal(t, "/dbaas-kafka/k-a", path)
	require.Len(t, d.users, 2)
	admin := dbaasUserArgs("svc", d.users[0])
	assert.True(t, time.Date(2028, 3, 1, 0, 0, 0, 0, time.UTC).Equal(*admin["accessCertificateExpiresAt"].Value.(*time.Time)))
	for k, v := range admin {
		assert.NotContains(t, []any{"synthetic-secret", "synthetic-key", "synthetic-cert"}, v.Value, k)
	}
	// A user without a certificate has no expiry, not year 1.
	assert.Nil(t, dbaasUserArgs("svc", d.users[1])["accessCertificateExpiresAt"].Value)

	s := engineSettingFields(d)
	assert.Equal(t, false, s["kafkaCertificateAuthenticationEnabled"].Value)
	assert.Equal(t, true, s["kafkaSaslAuthenticationEnabled"].Value)
	// Kafka has no configurable backup schedule.
	assert.Nil(t, backupFields(d)["backupScheduleHour"])

	// No authentication-methods block: the flags are null, not false.
	s = engineSettingFields(&dbaasDetail{kafka: &kafkaEngineSettings{}})
	assert.Nil(t, s["kafkaSaslAuthenticationEnabled"])
	// A block that leaves one flag out reports only the other.
	on := true
	s = engineSettingFields(&dbaasDetail{kafka: &kafkaEngineSettings{authentication: &v3.DBAASServiceKafkaAuthenticationMethods{Sasl: &on}}})
	assert.Equal(t, true, s["kafkaSaslAuthenticationEnabled"].Value)
	assert.Nil(t, s["kafkaCertificateAuthenticationEnabled"].Value)
}

// Synthetic: a Valkey service with an ACL user, and a ClickHouse service
// whose users carry no type.
func TestFetchDbaasDetailValkeyAndClickhouseUsers(t *testing.T) {
	var path string
	d, _, err := fetchDbaasDetail(dbaasCaClient(t, 200, `{
		"name": "v-a", "type": "valkey",
		"users": [
			{"username": "default", "type": "primary"},
			{"username": "reader", "type": "regular", "access-control": {"categories": ["+@read"], "commands": ["-flushall"], "keys": ["cache:*"]}}
		]
	}`, &path), "valkey", "v-a")
	require.NoError(t, err)
	assert.Equal(t, "/dbaas-valkey/v-a", path)
	require.Len(t, d.users, 2)
	assert.Nil(t, dbaasUserArgs("svc", d.users[0])["accessControl"].Value)
	assert.Equal(t, map[string]any{
		"categories": []any{"+@read"},
		"commands":   []any{"-flushall"},
		"keys":       []any{"cache:*"},
		"channels":   []any{},
	}, dbaasUserArgs("svc", d.users[1])["accessControl"].Value)

	d, _, err = fetchDbaasDetail(dbaasCaClient(t, 200, `{"name": "c-a", "type": "clickhouse", "users": [{"username": "avnadmin", "required": true}]}`, &path), "clickhouse", "c-a")
	require.NoError(t, err)
	require.Len(t, d.users, 1)
	u := dbaasUserArgs("svc", d.users[0])
	assert.Equal(t, "avnadmin", u["name"].Value)
	assert.Nil(t, u["type"].Value)
}

// Synthetic: the detail reaches the resource; a service type this provider
// does not know leaves the backup fields null.
func TestDbaasApplyDetailUsersAndBackups(t *testing.T) {
	r := &mqlExoscaleDbaasService{}
	r.applyDetail(&dbaasDetail{
		users:          []dbaasUser{{name: "app"}},
		backupSchedule: &dbaasBackupSchedule{hour: 22, minute: 5},
		backups:        []v3.DBAASServiceBackup{{BackupName: "b1", BackupTime: time.Date(2026, 11, 30, 22, 5, 0, 0, time.UTC)}},
	})
	assert.True(t, r.engineKnown)
	assert.Len(t, r.cacheUsers, 1)
	assert.Len(t, r.cacheBackups, 1)
	assert.Equal(t, int64(22), r.BackupScheduleHour.Data)
	assert.Equal(t, int64(5), r.BackupScheduleMinute.Data)
	require.False(t, r.LastBackupAt.IsNull())
	assert.Equal(t, 2026, r.LastBackupAt.Data.Year())
	assert.True(t, r.KafkaSaslAuthenticationEnabled.IsNull())

	// An engine without a schedule or backups.
	r = &mqlExoscaleDbaasService{}
	r.applyDetail(&dbaasDetail{})
	assert.True(t, r.engineKnown)
	assert.True(t, r.BackupScheduleHour.IsNull())
	assert.True(t, r.LastBackupAt.IsNull())

	r = &mqlExoscaleDbaasService{}
	r.applyDetail(nil)
	assert.False(t, r.engineKnown)
	assert.True(t, r.BackupScheduleMinute.IsNull())
	assert.True(t, r.LastBackupAt.IsNull())
}

// Synthetic: a PostgreSQL service record as the API encodes it, with server,
// pooler and audit settings; no live service was read.
func TestEngineSettingFieldsPG(t *testing.T) {
	var s v3.DBAASServicePG
	require.NoError(t, json.Unmarshal([]byte(`{
		"pg-settings": {
			"log_min_duration_statement": 1000,
			"password_encryption": "scram-sha-256",
			"log_error_verbosity": "VERBOSE",
			"jit": false,
			"autovacuum": {"autovacuum_naptime": 30, "autovacuum_vacuum_scale_factor": 0.2}
		},
		"pgbouncer-settings": {"server_reset_query_always": true, "autodb_pool_mode": "transaction"},
		"pgaudit-settings": {"feature_enabled": true, "log": ["ddl", "role"]}
	}`), &s))
	f := engineSettingFields(&dbaasDetail{pg: &pgEngineSettings{server: s.PGSettings, pgbouncer: s.PgbouncerSettings, pgaudit: s.PgauditSettings}})

	server := f["pgSettings"].Value.(map[string]any)
	assert.Equal(t, int64(1000), server["log_min_duration_statement"])
	assert.Equal(t, "scram-sha-256", server["password_encryption"])
	assert.Equal(t, "VERBOSE", server["log_error_verbosity"])
	assert.Equal(t, false, server["jit"])
	autovacuum := server["autovacuum"].(map[string]any)
	assert.Equal(t, int64(30), autovacuum["autovacuum_naptime"])
	assert.Equal(t, 0.2, autovacuum["autovacuum_vacuum_scale_factor"])
	// Settings left at their default are absent, not zero.
	assert.NotContains(t, server, "max_parallel_workers")

	assert.Equal(t, map[string]any{"server_reset_query_always": true, "autodb_pool_mode": "transaction"}, f["pgbouncerSettings"].Value)
	assert.Equal(t, map[string]any{"feature_enabled": true, "log": []any{"ddl", "role"}}, f["pgauditSettings"].Value)

	// Fields of the other engines are absent for PostgreSQL, which reads as null.
	assert.Nil(t, f["mysqlSettings"])
	assert.Nil(t, f["valkeySettings"])
	assert.Nil(t, f["valkeySslEnabled"])
	assert.Nil(t, f["grafanaSettings"])
	assert.Nil(t, f["opensearchSettings"].Value)
}

// Synthetic: a PostgreSQL service whose record has no settings blocks.
func TestEngineSettingFieldsPGUnset(t *testing.T) {
	f := engineSettingFields(&dbaasDetail{pg: &pgEngineSettings{}})
	assert.Nil(t, f["pgSettings"].Value)
	assert.Nil(t, f["pgbouncerSettings"].Value)
	assert.Nil(t, f["pgauditSettings"].Value)

	// A settings block with nothing set is an empty dict, not null.
	f = engineSettingFields(&dbaasDetail{pg: &pgEngineSettings{server: &v3.JSONSchemaPG{}}})
	assert.Equal(t, map[string]any{}, f["pgSettings"].Value)
}

// Synthetic: MySQL settings as the API encodes them, beyond the four values
// that have a field of their own.
func TestEngineSettingFieldsMysqlSettings(t *testing.T) {
	var s v3.DBAASServiceMysql
	require.NoError(t, json.Unmarshal([]byte(`{"mysql-settings": {
		"sql_mode": "ANSI,TRADITIONAL", "slow_query_log": true, "long_query_time": 2.5, "sql_require_primary_key": true, "max_connections": 200
	}}`), &s))
	f := engineSettingFields(&dbaasDetail{mysql: &mysqlEngineSettings{settings: s.MysqlSettings}})
	assert.Equal(t, map[string]any{
		"sql_mode":                "ANSI,TRADITIONAL",
		"slow_query_log":          true,
		"long_query_time":         2.5,
		"sql_require_primary_key": true,
		"max_connections":         int64(200),
	}, f["mysqlSettings"].Value)

	f = engineSettingFields(&dbaasDetail{mysql: &mysqlEngineSettings{}})
	assert.Nil(t, f["mysqlSettings"].Value)
}

// Synthetic: Valkey settings as the API encodes them.
func TestEngineSettingFieldsValkey(t *testing.T) {
	var s v3.DBAASServiceValkey
	require.NoError(t, json.Unmarshal([]byte(`{"valkey-settings": {
		"ssl": false, "maxmemory_policy": "allkeys-lru", "persistence": "rdb", "timeout": 300
	}}`), &s))
	f := engineSettingFields(&dbaasDetail{valkey: s.ValkeySettings})
	assert.Equal(t, false, f["valkeySslEnabled"].Value)
	assert.Equal(t, map[string]any{
		"ssl":              false,
		"maxmemory_policy": "allkeys-lru",
		"persistence":      "rdb",
		"timeout":          int64(300),
	}, f["valkeySettings"].Value)

	// A settings block that does not carry the flag leaves it null.
	f = engineSettingFields(&dbaasDetail{valkey: &v3.JSONSchemaValkey{}})
	assert.Nil(t, f["valkeySslEnabled"].Value)
	assert.Equal(t, map[string]any{}, f["valkeySettings"].Value)

	// No settings block: both fields are absent, which reads as null.
	f = engineSettingFields(&dbaasDetail{})
	assert.Nil(t, f["valkeySslEnabled"])
	assert.Nil(t, f["valkeySettings"])
}

// Synthetic: Grafana settings as the API encodes them, with two sign-in
// providers and a mail server configured. Every value that must not be
// exposed is the word "hidden", so the test can search the whole result.
func TestEngineSettingFieldsGrafana(t *testing.T) {
	var s v3.DBAASServiceGrafana
	require.NoError(t, json.Unmarshal([]byte(`{"grafana-settings": {
		"auth_basic_enabled": false,
		"allow_embedding": true,
		"cookie_samesite": "strict",
		"auth_github": {"allow_sign_up": true, "allowed_organizations": ["example"], "client_id": "hidden", "client_secret": "hidden"},
		"auth_generic_oauth": {
			"allow_sign_up": false, "name": "sso", "scopes": ["openid"],
			"client_id": "hidden", "client_secret": "hidden", "api_url": "hidden", "auth_url": "hidden", "token_url": "hidden"
		},
		"smtp_server": {
			"host": "mail.example.com", "port": 587, "from_address": "grafana@example.com", "skip_verify": true,
			"starttls_policy": "MandatoryStartTLS", "username": "hidden", "password": "hidden"
		}
	}}`), &s))
	f := engineSettingFields(&dbaasDetail{grafana: s.GrafanaSettings})
	assert.Equal(t, false, f["grafanaBasicAuthEnabled"].Value)
	assert.Equal(t, map[string]any{
		"auth_basic_enabled": false,
		"allow_embedding":    true,
		"cookie_samesite":    "strict",
		// A configured provider stays visible without its credentials.
		"auth_github":        map[string]any{"allow_sign_up": true, "allowed_organizations": []any{"example"}},
		"auth_generic_oauth": map[string]any{"allow_sign_up": false, "name": "sso", "scopes": []any{"openid"}},
		"smtp_server": map[string]any{
			"host": "mail.example.com", "port": int64(587), "from_address": "grafana@example.com", "skip_verify": true,
			"starttls_policy": "MandatoryStartTLS",
		},
	}, f["grafanaSettings"].Value)
	assertNoHiddenValue(t, f["grafanaSettings"].Value)

	f = engineSettingFields(&dbaasDetail{grafana: &v3.JSONSchemaGrafana{}})
	assert.Nil(t, f["grafanaBasicAuthEnabled"].Value)
	assert.Equal(t, map[string]any{}, f["grafanaSettings"].Value)
}

// Synthetic: OpenSearch settings as the API encodes them, with an email
// sender configured.
func TestEngineSettingFieldsOpensearch(t *testing.T) {
	var s v3.DBAASServiceOpensearch
	require.NoError(t, json.Unmarshal([]byte(`{"opensearch-settings": {
		"enable_security_audit": true,
		"action_destructive_requires_name": true,
		"http_max_content_length": 1048576,
		"email-sender": {"email_sender_name": "alerts", "email_sender_username": "hidden", "email_sender_password": "hidden"},
		"auth_failure_listeners": {"ip_rate_limiting": {"allowed_tries": 5, "type": "ip"}}
	}}`), &s))
	f := engineSettingFields(&dbaasDetail{opensearch: s.OpensearchSettings})
	assert.Equal(t, map[string]any{
		"enable_security_audit":            true,
		"action_destructive_requires_name": true,
		"http_max_content_length":          int64(1048576),
		"email-sender":                     map[string]any{"email_sender_name": "alerts"},
		"auth_failure_listeners":           map[string]any{"ip_rate_limiting": map[string]any{"allowed_tries": int64(5), "type": "ip"}},
	}, f["opensearchSettings"].Value)
	assertNoHiddenValue(t, f["opensearchSettings"].Value)
}

// assertNoHiddenValue fails when a value the fixture marked "hidden" reached
// the result at any depth.
func assertNoHiddenValue(t *testing.T, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "hidden")
}

// settingKeys collects the JSON key of every field of an SDK settings type,
// nested types included.
func settingKeys(typ reflect.Type, into map[string]struct{}) {
	for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice {
		typ = typ.Elem()
	}
	if typ.Kind() != reflect.Struct {
		return
	}
	for i := range typ.NumField() {
		f := typ.Field(i)
		key, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if key == "" || key == "-" {
			continue
		}
		into[key] = struct{}{}
		settingKeys(f.Type, into)
	}
}

// Every key of the SDK's settings types that looks like a credential, an
// account name or a URL is either left out of the settings dicts or listed
// here as reviewed. A new key of that shape in an SDK upgrade fails this test
// until someone decides which of the two it is.
func TestEngineSettingsCredentialKeys(t *testing.T) {
	keys := map[string]struct{}{}
	for _, typ := range []any{
		v3.JSONSchemaPG{}, v3.JSONSchemaPgbouncer{}, v3.JSONSchemaPgaudit{}, v3.JSONSchemaMysql{},
		v3.JSONSchemaValkey{}, v3.JSONSchemaOpensearch{}, v3.JSONSchemaGrafana{},
	} {
		settingKeys(reflect.TypeOf(typ), keys)
	}
	// Reviewed against egoscale v3.1.69: none of these holds a credential, an
	// account or a URL.
	harmless := map[string]bool{
		// PostgreSQL: the name of the hash algorithm.
		"password_encryption": true,
		// MySQL: word lengths, limits, a flag and a table name.
		"innodb_ft_max_token_size":      true,
		"innodb_ft_min_token_size":      true,
		"innodb_ft_user_stopword_table": true,
		"max_seeks_for_key":             true,
		"max_user_connections":          true,
		"sql_require_primary_key":       true,
		// Valkey: event class flags.
		"notify_keyspace_events": true,
		// OpenSearch: login rate limiting, with the kind of backend.
		"auth_failure_listeners":                   true,
		"internal_authentication_backend_limiting": true,
		"authentication_backend":                   true,
		// Grafana: flags, and the sign-in provider blocks, whose own keys
		// this test walks too.
		"auth_basic_enabled":                true,
		"dataproxy_send_user_header":        true,
		"oauth_allow_insecure_email_lookup": true,
		"user_auto_assign_org":              true,
		"user_auto_assign_org_role":         true,
		"auth_azuread":                      true,
		"auth_generic_oauth":                true,
		"auth_github":                       true,
		"auth_gitlab":                       true,
		"auth_google":                       true,
	}
	shape := regexp.MustCompile(`(?i)pass|secret|token|credential|private|user|auth|key|_ur[li]$|^ur[li]`)
	for key := range keys {
		if !shape.MatchString(key) || harmless[key] {
			continue
		}
		assert.Truef(t, isCredentialSettingKey(key), "setting %q looks like a credential and is neither left out nor reviewed", key)
	}
	// The keys the SDK has today that must never be exposed.
	for _, key := range []string{
		"password", "username", "client_id", "client_secret", "auth_url", "token_url", "api_url",
		"email_sender_password", "email_sender_username",
	} {
		assert.Containsf(t, keys, key, "the SDK no longer has %q; the list is stale", key)
		assert.Truef(t, isCredentialSettingKey(key), "%q must be left out", key)
	}
}

// Synthetic: a service list entry with an end of life notice; no live service
// was read.
func TestNotificationDicts(t *testing.T) {
	var s v3.DBAASServiceCommon
	require.NoError(t, json.Unmarshal([]byte(`{"name": "db-a", "notifications": [{
		"level": "warning", "type": "service_end_of_life", "message": "PostgreSQL 13 reaches end of life soon.",
		"metadata": {"service_end_of_life_time": "2027-02-01T00:00:00Z", "upgrade_to_version": 17}
	}, {"level": "notice", "type": "service_powered_off_removal", "message": "The service is powered off."}]}`), &s))
	assert.Equal(t, []any{
		map[string]any{
			"level": "warning", "type": "service_end_of_life", "message": "PostgreSQL 13 reaches end of life soon.",
			"metadata": map[string]any{"service_end_of_life_time": "2027-02-01T00:00:00Z", "upgrade_to_version": int64(17)},
		},
		// A notice without metadata has a null metadata, not an empty one.
		map[string]any{"level": "notice", "type": "service_powered_off_removal", "message": "The service is powered off.", "metadata": nil},
	}, notificationDicts(s.Notifications))

	// No notification is an empty list, so a check over the list passes.
	assert.Equal(t, []any{}, notificationDicts(nil))
}

// Synthetic: node states of a three-node PostgreSQL service, one node without
// a role.
func TestNodeStateDicts(t *testing.T) {
	var s v3.DBAASServicePG
	require.NoError(t, json.Unmarshal([]byte(`{"node-states": [
		{"name": "db-a-1", "role": "master", "state": "running"},
		{"name": "db-a-2", "role": "standby", "state": "syncing_data"},
		{"name": "db-a-3", "state": "setting_up_vm"}
	]}`), &s))
	assert.Equal(t, []any{
		map[string]any{"name": "db-a-1", "role": "master", "state": "running"},
		map[string]any{"name": "db-a-2", "role": "standby", "state": "syncing_data"},
		map[string]any{"name": "db-a-3", "role": nil, "state": "setting_up_vm"},
	}, nodeStateDicts(s.NodeStates))
}

// Synthetic: a maintenance block with one scheduled update and one that has
// only a description.
func TestDbaasPendingUpdateArgs(t *testing.T) {
	var s v3.DBAASServicePG
	require.NoError(t, json.Unmarshal([]byte(`{"maintenance": {"dow": "sunday", "time": "02:00:00", "updates": [
		{"description": "Security update", "deadline": "2027-01-20T00:00:00Z", "start-after": "2027-01-05T00:00:00Z", "start-at": "2027-01-10T02:00:00Z"},
		{"description": "Minor version upgrade"}
	]}}`), &s))
	require.Len(t, s.Maintenance.Updates, 2)

	a := dbaasPendingUpdateArgs("exoscale.dbaas.service/ch-gva-2/db-a", 0, s.Maintenance.Updates[0])
	assert.Equal(t, "exoscale.dbaas.service/ch-gva-2/db-a/pendingUpdate/0", a["__id"].Value)
	assert.Equal(t, "Security update", a["description"].Value)
	assert.Equal(t, time.Date(2027, 1, 20, 0, 0, 0, 0, time.UTC), a["deadlineAt"].Value.(*time.Time).UTC())
	assert.Equal(t, time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC), a["earliestStartAt"].Value.(*time.Time).UTC())
	assert.Equal(t, time.Date(2027, 1, 10, 2, 0, 0, 0, time.UTC), a["startAt"].Value.(*time.Time).UTC())

	// Two updates of one service never share an id.
	b := dbaasPendingUpdateArgs("exoscale.dbaas.service/ch-gva-2/db-a", 1, s.Maintenance.Updates[1])
	assert.NotEqual(t, a["__id"].Value, b["__id"].Value)
	// An absent time is null, not year 1.
	assert.Nil(t, b["deadlineAt"].Value)
	assert.Nil(t, b["earliestStartAt"].Value)
	assert.Nil(t, b["startAt"].Value)
}

// Synthetic: what applyDetail leaves on the resource for the maintenance
// block, the nodes and the engine settings.
func TestDbaasApplyDetailSettingsAndMaintenance(t *testing.T) {
	ssl := true
	r := &mqlExoscaleDbaasService{}
	r.applyDetail(&dbaasDetail{
		ipFilter:    []string{},
		maintenance: &v3.DBAASServiceMaintenance{Dow: "sunday", Time: "02:00:00", Updates: []v3.DBAASServiceUpdate{{Description: "Security update"}}},
		nodeStates:  []v3.DBAASNodeState{{Name: "cache-1", State: "running"}},
		valkey:      &v3.JSONSchemaValkey{SSL: &ssl},
	})
	assert.True(t, r.maintenanceKnown)
	require.Len(t, r.cacheUpdates, 1)
	assert.Equal(t, "Security update", r.cacheUpdates[0].Description)
	assert.Equal(t, []any{map[string]any{"name": "cache-1", "role": nil, "state": "running"}}, r.NodeStates.Data)
	assert.False(t, r.ValkeySslEnabled.IsNull())
	assert.True(t, r.ValkeySslEnabled.Data)
	assert.Equal(t, map[string]any{"ssl": true}, r.ValkeySettings.Data)
	// Settings of the other engines are null.
	assert.True(t, r.PgSettings.IsNull())
	assert.True(t, r.PgbouncerSettings.IsNull())
	assert.True(t, r.PgauditSettings.IsNull())
	assert.True(t, r.MysqlSettings.IsNull())
	assert.True(t, r.OpensearchSettings.IsNull())
	assert.True(t, r.GrafanaSettings.IsNull())
	assert.True(t, r.GrafanaBasicAuthEnabled.IsNull())

	// No maintenance block and no nodes: the pending updates stay unknown and
	// the node states are null.
	r = &mqlExoscaleDbaasService{}
	r.applyDetail(&dbaasDetail{ipFilter: []string{}})
	assert.False(t, r.maintenanceKnown)
	assert.True(t, r.NodeStates.IsNull())
	assert.True(t, r.ValkeySslEnabled.IsNull())
}

// Synthetic: the engine records as the API serves them, to check that every
// engine's settings and node states are read from its own response.
func TestFetchDbaasDetailSettingsAndNodeStates(t *testing.T) {
	nodes := `"node-states": [{"name": "db-a-1", "state": "running"}]`
	bodies := map[string]string{
		"pg":         `{"name": "db-a", ` + nodes + `, "pg-settings": {"jit": true}, "pgbouncer-settings": {"min_pool_size": 5}, "pgaudit-settings": {"log_catalog": false}}`,
		"mysql":      `{"name": "db-a", ` + nodes + `, "mysql-settings": {"slow_query_log": true}}`,
		"valkey":     `{"name": "db-a", ` + nodes + `, "valkey-settings": {"ssl": true}}`,
		"opensearch": `{"name": "db-a", ` + nodes + `, "opensearch-settings": {"enable_security_audit": true}}`,
		"grafana":    `{"name": "db-a", ` + nodes + `, "grafana-settings": {"auth_basic_enabled": true}}`,
		"kafka":      `{"name": "db-a", ` + nodes + `}`,
		"clickhouse": `{"name": "db-a", ` + nodes + `}`,
		"thanos":     `{"name": "db-a", ` + nodes + `}`,
	}
	for engine, body := range bodies {
		var path string
		d, _, err := fetchDbaasDetail(dbaasCaClient(t, 200, body, &path), engine, "db-a")
		require.NoError(t, err, engine)
		require.Len(t, d.nodeStates, 1, engine)
		assert.Equal(t, "db-a-1", d.nodeStates[0].Name, engine)
		f := engineSettingFields(d)
		switch engine {
		case "pg":
			assert.Equal(t, map[string]any{"jit": true}, f["pgSettings"].Value)
			assert.Equal(t, map[string]any{"min_pool_size": int64(5)}, f["pgbouncerSettings"].Value)
			assert.Equal(t, map[string]any{"log_catalog": false}, f["pgauditSettings"].Value)
		case "mysql":
			assert.Equal(t, map[string]any{"slow_query_log": true}, f["mysqlSettings"].Value)
		case "valkey":
			assert.Equal(t, true, f["valkeySslEnabled"].Value)
		case "opensearch":
			assert.Equal(t, map[string]any{"enable_security_audit": true}, f["opensearchSettings"].Value)
		case "grafana":
			assert.Equal(t, true, f["grafanaBasicAuthEnabled"].Value)
		}
	}
}

func TestFetchDbaasAclsOpensearch(t *testing.T) {
	// Synthetic: an OpenSearch ACL configuration as egoscale v3 decodes it,
	// with ACLs off, two users and one user without rules; no live service
	// was read.
	var path string
	a, op, err := fetchDbaasAcls(dbaasCaClient(t, 200, `{
		"acl-enabled": false,
		"extended-acl-enabled": true,
		"acls": [
			{"username": "app", "rules": [{"index": "logs-*", "permission": "read"}, {"index": "*", "permission": "admin"}]},
			{"username": "idle"},
			{"username": "blocked", "rules": [{"index": "secret", "permission": "deny"}]}
		]
	}`, &path), "opensearch", "os-a")
	require.NoError(t, err)
	assert.Equal(t, "", op)
	assert.Equal(t, "/dbaas-opensearch/os-a/acl-config", path)
	f := aclFields(a)
	assert.Equal(t, false, f["opensearchAclsEnabled"].Value)
	assert.Equal(t, true, f["opensearchExtendedAclsEnabled"].Value)
	assert.Equal(t, []any{
		map[string]any{"username": "app", "index": "logs-*", "permission": "read"},
		map[string]any{"username": "app", "index": "*", "permission": "admin"},
		map[string]any{"username": "blocked", "index": "secret", "permission": "deny"},
	}, f["opensearchAcls"].Value)
	// The Kafka fields stay absent, which reads as null.
	assert.Nil(t, f["kafkaTopicAcls"])
	assert.Nil(t, f["kafkaSchemaRegistryAcls"])
}

func TestFetchDbaasAclsOpensearchUnset(t *testing.T) {
	// Synthetic: an answer without the enable flags and without rules. The
	// flags are null, never false, and the rule list is empty, not null.
	var path string
	a, _, err := fetchDbaasAcls(dbaasCaClient(t, 200, `{}`, &path), "opensearch", "os-a")
	require.NoError(t, err)
	f := aclFields(a)
	require.NotNil(t, f["opensearchAclsEnabled"])
	assert.Nil(t, f["opensearchAclsEnabled"].Value)
	assert.Nil(t, f["opensearchExtendedAclsEnabled"].Value)
	assert.Equal(t, []any{}, f["opensearchAcls"].Value)

	// Synthetic: a rule without a permission; the permission is null.
	a, _, err = fetchDbaasAcls(dbaasCaClient(t, 200, `{"acls": [{"username": "app", "rules": [{"index": "i"}]}]}`, &path), "opensearch", "os-a")
	require.NoError(t, err)
	assert.Equal(t, []any{map[string]any{"username": "app", "index": "i", "permission": nil}}, aclFields(a)["opensearchAcls"].Value)
}

func TestFetchDbaasAclsKafka(t *testing.T) {
	// Synthetic: a Kafka ACL configuration as egoscale v3 decodes it, with
	// the default wildcard entry; no live service was read.
	var path string
	a, _, err := fetchDbaasAcls(dbaasCaClient(t, 200, `{
		"topic-acl": [
			{"id": "default", "username": "avnadmin", "topic": "*", "permission": "admin"},
			{"id": "acl4a1b", "username": "reader-*", "topic": "orders", "permission": "read"}
		],
		"schema-registry-acl": [
			{"id": "default-sr-admin-config", "username": "avnadmin", "resource": "Config:", "permission": "schema_registry_write"},
			{"username": "reader", "resource": "Subject:orders-value", "permission": "schema_registry_read"}
		]
	}`, &path), "kafka", "k-a")
	require.NoError(t, err)
	assert.Equal(t, "/dbaas-kafka/k-a/acl-config", path)
	f := aclFields(a)
	assert.Equal(t, []any{
		map[string]any{"id": "default", "username": "avnadmin", "topic": "*", "permission": "admin"},
		map[string]any{"id": "acl4a1b", "username": "reader-*", "topic": "orders", "permission": "read"},
	}, f["kafkaTopicAcls"].Value)
	assert.Equal(t, []any{
		map[string]any{"id": "default-sr-admin-config", "username": "avnadmin", "resource": "Config:", "permission": "schema_registry_write"},
		map[string]any{"id": nil, "username": "reader", "resource": "Subject:orders-value", "permission": "schema_registry_read"},
	}, f["kafkaSchemaRegistryAcls"].Value)
	// The OpenSearch fields stay absent, which reads as null rather than as
	// ACLs being off.
	assert.Nil(t, f["opensearchAclsEnabled"])
	assert.Nil(t, f["opensearchAcls"])

	// Synthetic: a Kafka service without any entry; both lists are empty.
	a, _, err = fetchDbaasAcls(dbaasCaClient(t, 200, `{}`, &path), "kafka", "k-a")
	require.NoError(t, err)
	f = aclFields(a)
	assert.Equal(t, []any{}, f["kafkaTopicAcls"].Value)
	assert.Equal(t, []any{}, f["kafkaSchemaRegistryAcls"].Value)
}

func TestFetchDbaasAclsOtherEngines(t *testing.T) {
	// Synthetic: service types without an ACL configuration. No request is
	// made, and no ACL field is computed.
	for _, engine := range []string{"pg", "mysql", "valkey", "grafana", "clickhouse", "thanos", "unknown"} {
		path := "not requested"
		a, op, err := fetchDbaasAcls(dbaasCaClient(t, 200, `{"acl-enabled": false}`, &path), engine, "db-a")
		require.NoError(t, err, engine)
		assert.Nil(t, a, engine)
		assert.Equal(t, "", op, engine)
		assert.Equal(t, "not requested", path, engine)
		assert.Empty(t, aclFields(a), engine)
		assert.False(t, dbaasTypeHasAcls(engine), engine)
	}
	assert.True(t, dbaasTypeHasAcls("opensearch"))
	assert.True(t, dbaasTypeHasAcls("kafka"))
}

func TestFetchDbaasAclsRefusal(t *testing.T) {
	// Synthetic: an API key whose IAM policy denies the operation. The
	// refusal is an error naming the operation, never an empty ACL list.
	for engine, wantOp := range map[string]string{
		"opensearch": "get-dbaas-opensearch-acl-config",
		"kafka":      "get-dbaas-kafka-acl-config",
	} {
		var path string
		a, op, err := fetchDbaasAcls(dbaasCaClient(t, 403, `{"message":"Forbidden by IAM policy"}`, &path), engine, "db-a")
		require.Error(t, err, engine)
		assert.Nil(t, a, engine)
		assert.Equal(t, wantOp, op, engine)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(classifyError(err, op)), engine)
	}
}

func TestDbaasAclFieldNullForOtherEngines(t *testing.T) {
	// Synthetic: a PostgreSQL service. Every ACL field resolves to null
	// without a connection, and the boolean is null rather than false.
	r := &mqlExoscaleDbaasService{}
	r.Type = plugin.TValue[string]{Data: "pg", State: plugin.StateIsSet}
	enabled, err := r.opensearchAclsEnabled()
	require.NoError(t, err)
	assert.False(t, enabled)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.OpensearchAclsEnabled.State)
	_, err = r.opensearchExtendedAclsEnabled()
	require.NoError(t, err)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.OpensearchExtendedAclsEnabled.State)
	rules, err := r.opensearchAcls()
	require.NoError(t, err)
	assert.Nil(t, rules)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.OpensearchAcls.State)
	topics, err := r.kafkaTopicAcls()
	require.NoError(t, err)
	assert.Nil(t, topics)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.KafkaTopicAcls.State)
	registry, err := r.kafkaSchemaRegistryAcls()
	require.NoError(t, err)
	assert.Nil(t, registry)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.KafkaSchemaRegistryAcls.State)
}

func TestDbaasAclFieldCached(t *testing.T) {
	// Synthetic: ACL fields already read for an OpenSearch service. The
	// accessors serve them, and a stored error is returned for every field.
	r := &mqlExoscaleDbaasService{}
	on := true
	r.aclDone = true
	r.cacheAcls = aclFields(&dbaasAcls{opensearch: &v3.DBAASOpensearchAclConfig{
		AclEnabled: &on,
		Acls: []v3.DBAASOpensearchAclConfigAcls{{Username: "app", Rules: []v3.DBAASOpensearchAclConfigAclsRules{
			{Index: "*", Permission: v3.EnumOpensearchRulePermissionReadwrite},
		}}},
	}})
	enabled, err := r.opensearchAclsEnabled()
	require.NoError(t, err)
	assert.True(t, enabled)
	assert.Equal(t, plugin.StateIsSet, r.OpensearchAclsEnabled.State)
	rules, err := r.opensearchAcls()
	require.NoError(t, err)
	assert.Equal(t, []any{map[string]any{"username": "app", "index": "*", "permission": "readwrite"}}, rules)
	topics, err := r.kafkaTopicAcls()
	require.NoError(t, err)
	assert.Nil(t, topics)

	failed := &mqlExoscaleDbaasService{}
	failed.aclDone, failed.aclErr = true, llx.Forbidden(assert.AnError)
	_, err = failed.opensearchAclsEnabled()
	assert.ErrorIs(t, err, llx.ErrForbidden)
	_, err = failed.kafkaTopicAcls()
	assert.ErrorIs(t, err, llx.ErrForbidden)
}
