// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/atlas-sdk/v20250312029/admin"
)

func TestSplitBootstrapServers(t *testing.T) {
	// Synthetic: the comma-separated form the Atlas API documents for
	// bootstrapServers, with the whitespace and empty segments a hand-entered
	// value can carry; no live workspace was available.
	tests := []struct {
		in   string
		want []string
	}{
		{"", []string{}},
		{"broker-1.example.com:9092", []string{"broker-1.example.com:9092"}},
		{"b1.example.com:9093,b2.example.com:9093", []string{"b1.example.com:9093", "b2.example.com:9093"}},
		{" b1.example.com:9093 , ,b2.example.com:9093,", []string{"b1.example.com:9093", "b2.example.com:9093"}},
	}
	for _, tc := range tests {
		assert.Equal(t, tc.want, splitBootstrapServers(tc.in), "input %q", tc.in)
	}
}

func decodeStreamConnection(t *testing.T, payload string) admin.StreamsConnection {
	t.Helper()
	var c admin.StreamsConnection
	require.NoError(t, json.Unmarshal([]byte(payload), &c))
	return c
}

func TestStreamConnectionFieldsKafka(t *testing.T) {
	// Synthetic: shaped like the documented Atlas Kafka connection response;
	// no live workspace was available. The write-only credentials are included
	// to prove they never reach a field.
	c := decodeStreamConnection(t, `{
		"name": "orders-kafka",
		"type": "Kafka",
		"state": "READY",
		"bootstrapServers": "b1.example.com:9093,b2.example.com:9093",
		"security": {
			"protocol": "SASL_SSL",
			"brokerPublicCertificate": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
		},
		"authentication": {
			"mechanism": "SCRAM-512",
			"username": "stream-reader",
			"password": "hunter2-secret",
			"sslKey": "PRIVATE-KEY-SECRET",
			"sslKeyPassword": "KEY-PASSWORD-SECRET",
			"clientSecret": "CLIENT-SECRET"
		},
		"networking": {"access": {"type": "PRIVATE_LINK"}}
	}`)

	f := streamConnectionFields(c)
	assert.Equal(t, "orders-kafka", f["name"].Value)
	assert.Equal(t, "Kafka", f["type"].Value)
	assert.Equal(t, "READY", f["state"].Value)
	assert.Equal(t, "SASL_SSL", f["securityProtocol"].Value)
	assert.Equal(t, "SCRAM-512", f["authenticationMechanism"].Value)
	assert.Equal(t, "stream-reader", f["authenticationUsername"].Value)
	assert.Equal(t, "PRIVATE_LINK", f["networkAccessType"].Value)
	assert.Equal(t, []any{"b1.example.com:9093", "b2.example.com:9093"}, f["bootstrapServers"].Value)

	dump := fmt.Sprintf("%#v", f)
	for _, secret := range []string{"hunter2-secret", "PRIVATE-KEY-SECRET", "KEY-PASSWORD-SECRET", "CLIENT-SECRET"} {
		assert.NotContains(t, dump, secret)
	}
}

func TestStreamConnectionFieldsOAuthBearer(t *testing.T) {
	// Synthetic: an OAUTHBEARER Kafka connection over SASL_PLAINTEXT, the
	// transport that sends data to the brokers without TLS.
	c := decodeStreamConnection(t, `{
		"name": "events",
		"type": "Kafka",
		"bootstrapServers": "kafka.example.com:9092",
		"security": {"protocol": "SASL_PLAINTEXT"},
		"authentication": {"mechanism": "OAUTHBEARER", "method": "OIDC", "clientId": "abc"}
	}`)

	f := streamConnectionFields(c)
	assert.Equal(t, "SASL_PLAINTEXT", f["securityProtocol"].Value)
	assert.Equal(t, "OAUTHBEARER", f["authenticationMechanism"].Value)
	assert.Equal(t, "OIDC", f["authenticationMethod"].Value)
	assert.Nil(t, f["authenticationUsername"].Value)
	assert.Nil(t, f["networkAccessType"].Value)
}

func TestStreamConnectionFieldsClusterHasNoKafkaSettings(t *testing.T) {
	// Synthetic: a Cluster connection carries no security, authentication or
	// networking block, so the Kafka fields stay null rather than empty.
	c := decodeStreamConnection(t, `{
		"name": "atlas-src",
		"type": "Cluster",
		"clusterName": "Cluster0",
		"dbRoleToExecute": {"role": "atlasAdmin", "type": "BUILT_IN"}
	}`)

	f := streamConnectionFields(c)
	assert.Equal(t, "Cluster", f["type"].Value)
	assert.Nil(t, f["securityProtocol"].Value)
	assert.Nil(t, f["authenticationMechanism"].Value)
	assert.Nil(t, f["networkAccessType"].Value)
	assert.Nil(t, f["errorMessage"].Value)
	assert.Equal(t, []any{}, f["bootstrapServers"].Value)
}

func TestStreamWorkspaceFields(t *testing.T) {
	// Synthetic: shaped like the documented stream workspace listing entry; no
	// live workspace was available.
	var tenant admin.StreamsTenant
	require.NoError(t, json.Unmarshal([]byte(`{
		"_id": "6650c9e2b2f0a4235f6a1b11",
		"name": "orders",
		"groupId": "6650c9e2b2f0a4235f6a1b00",
		"hostnames": ["atlas-stream-abc.virginia-usa.a.query.mongodb.net"],
		"dataProcessRegion": {"cloudProvider": "AWS", "region": "VIRGINIA_USA"},
		"failoverRegions": [{"cloudProvider": "AWS", "region": "OREGON_USA"}],
		"streamConfig": {"tier": "SP30", "maxTierSize": "SP50"}
	}`), &tenant))

	f := streamWorkspaceFields(tenant)
	assert.Equal(t, "6650c9e2b2f0a4235f6a1b11", f["id"].Value)
	assert.Equal(t, "orders", f["name"].Value)
	assert.Equal(t, "AWS", f["cloudProvider"].Value)
	assert.Equal(t, "VIRGINIA_USA", f["region"].Value)
	assert.Equal(t, []any{map[string]any{"cloudProvider": "AWS", "region": "OREGON_USA"}}, f["failoverRegions"].Value)
	assert.Equal(t, []any{"atlas-stream-abc.virginia-usa.a.query.mongodb.net"}, f["hostnames"].Value)
	assert.Equal(t, "SP30", f["tier"].Value)
	assert.Equal(t, "SP50", f["maxTierSize"].Value)
}

func TestStreamWorkspaceFieldsAbsentSettingsStayNull(t *testing.T) {
	// Synthetic: a workspace entry with no region or stream config.
	var tenant admin.StreamsTenant
	require.NoError(t, json.Unmarshal([]byte(`{"name": "bare"}`), &tenant))

	f := streamWorkspaceFields(tenant)
	assert.Nil(t, f["cloudProvider"].Value)
	assert.Nil(t, f["region"].Value)
	assert.Nil(t, f["tier"].Value)
	assert.Nil(t, f["maxTierSize"].Value)
	assert.Equal(t, []any{}, f["failoverRegions"].Value)
}
