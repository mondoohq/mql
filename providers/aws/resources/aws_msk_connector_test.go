// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	kctypes "github.com/aws/aws-sdk-go-v2/service/kafkaconnect/types"
	"github.com/stretchr/testify/assert"
)

func TestNewMskConnectorCluster(t *testing.T) {
	// Measured: a connector in eu-west-3, 2026-12-29, with replaced IDs.
	got := newMskConnectorCluster(kctypes.ConnectorSummary{
		KafkaCluster: &kctypes.KafkaClusterDescription{ApacheKafkaCluster: &kctypes.ApacheKafkaClusterDescription{
			BootstrapServers: aws.String("10.32.1.10:9094,10.32.2.10:9094"),
			Vpc:              &kctypes.VpcDescription{Subnets: []string{"subnet-1", "subnet-2"}, SecurityGroups: []string{"sg-1"}},
		}},
		KafkaClusterEncryptionInTransit:  &kctypes.KafkaClusterEncryptionInTransitDescription{EncryptionType: "PLAINTEXT"},
		KafkaClusterClientAuthentication: &kctypes.KafkaClusterClientAuthenticationDescription{AuthenticationType: "NONE"},
	})
	assert.Equal(t, mskConnectorCluster{
		bootstrapServers: []string{"10.32.1.10:9094", "10.32.2.10:9094"},
		subnetIDs:        []string{"subnet-1", "subnet-2"},
		securityGroupIDs: []string{"sg-1"},
		encryption:       aws.String("PLAINTEXT"),
		authentication:   aws.String("NONE"),
	}, got)

	// Synthetic: a summary without cluster data. The encryption is unknown, not
	// off.
	assert.Equal(t, mskConnectorCluster{}, newMskConnectorCluster(kctypes.ConnectorSummary{}))
}
