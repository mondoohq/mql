// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v3 "github.com/exoscale/egoscale/v3"
	"github.com/exoscale/egoscale/v3/credentials"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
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
