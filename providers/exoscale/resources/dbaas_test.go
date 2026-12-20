// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
