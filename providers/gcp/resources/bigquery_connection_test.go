// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"cloud.google.com/go/bigquery/connection/apiv1/connectionpb"
	"github.com/stretchr/testify/assert"
)

func TestBigqueryConnectionTypedFields(t *testing.T) {
	// Synthetic: one connection per properties variant; no live connection was read.
	cloudSql := bigqueryConnectionTypedFields(&connectionpb.Connection{
		Properties: &connectionpb.Connection_CloudSql{CloudSql: &connectionpb.CloudSqlProperties{
			InstanceId:       "p1:us-central1:pg",
			Database:         "app",
			Type:             connectionpb.CloudSqlProperties_POSTGRES,
			Credential:       &connectionpb.CloudSqlCredential{Username: "bq", Password: "never-read"},
			ServiceAccountId: "service-1@gcp-sa-bigqueryconnection.iam.gserviceaccount.com",
		}},
	})
	assert.Equal(t, "p1:us-central1:pg", cloudSql.cloudSqlInstanceId)
	assert.Equal(t, "POSTGRES", cloudSql.cloudSqlDatabaseType)
	assert.Equal(t, "bq", cloudSql.cloudSqlUsername)
	assert.Equal(t, "service-1@gcp-sa-bigqueryconnection.iam.gserviceaccount.com", cloudSql.serviceAccountEmail)
	for _, v := range cloudSql.args() {
		assert.NotEqual(t, "never-read", v.Value)
	}

	unspecified := bigqueryConnectionTypedFields(&connectionpb.Connection{
		Properties: &connectionpb.Connection_CloudSql{CloudSql: &connectionpb.CloudSqlProperties{}},
	})
	assert.Equal(t, "", unspecified.cloudSqlDatabaseType)

	resource := bigqueryConnectionTypedFields(&connectionpb.Connection{
		Properties: &connectionpb.Connection_CloudResource{CloudResource: &connectionpb.CloudResourceProperties{
			ServiceAccountId: "bqcx-1-abcd@gcp-sa-bigquery-condel.iam.gserviceaccount.com",
		}},
	})
	assert.Equal(t, "bqcx-1-abcd@gcp-sa-bigquery-condel.iam.gserviceaccount.com", resource.serviceAccountEmail)

	spark := bigqueryConnectionTypedFields(&connectionpb.Connection{
		Properties: &connectionpb.Connection_Spark{Spark: &connectionpb.SparkProperties{
			ServiceAccountId:         "bqcx-2@gcp-sa-bigquery-condel.iam.gserviceaccount.com",
			MetastoreServiceConfig:   &connectionpb.MetastoreServiceConfig{MetastoreService: "projects/p/locations/us-central1/services/ms"},
			SparkHistoryServerConfig: &connectionpb.SparkHistoryServerConfig{DataprocCluster: "projects/p/regions/us-central1/clusters/hist"},
		}},
	})
	assert.Equal(t, "projects/p/locations/us-central1/services/ms", spark.sparkMetastoreService)
	assert.Equal(t, "projects/p/regions/us-central1/clusters/hist", spark.dataprocCluster)

	spanner := bigqueryConnectionTypedFields(&connectionpb.Connection{
		Properties: &connectionpb.Connection_CloudSpanner{CloudSpanner: &connectionpb.CloudSpannerProperties{
			Database: "projects/p/instances/i/databases/d", UseDataBoost: true, UseParallelism: true, MaxParallelism: 8, DatabaseRole: "reader",
		}},
	})
	assert.True(t, spanner.spannerUseDataBoost)
	assert.Equal(t, int64(8), spanner.spannerMaxParallelism)
	assert.Equal(t, "reader", spanner.spannerDatabaseRole)

	aws := bigqueryConnectionTypedFields(&connectionpb.Connection{
		Properties: &connectionpb.Connection_Aws{Aws: &connectionpb.AwsProperties{
			AuthenticationMethod: &connectionpb.AwsProperties_AccessRole{AccessRole: &connectionpb.AwsAccessRole{
				IamRoleId: "arn:aws:iam::111122223333:role/bq-omni", Identity: "1234567890",
			}},
		}},
	})
	assert.Equal(t, "arn:aws:iam::111122223333:role/bq-omni", aws.awsIamRoleArn)
	assert.Equal(t, "1234567890", aws.awsIdentity)

	azure := bigqueryConnectionTypedFields(&connectionpb.Connection{
		Properties: &connectionpb.Connection_Azure{Azure: &connectionpb.AzureProperties{
			CustomerTenantId: "tenant", FederatedApplicationClientId: "app", Identity: "id",
		}},
	})
	assert.Equal(t, "tenant", azure.azureCustomerTenantId)
	assert.Equal(t, "app", azure.azureFederatedApplicationClientId)

	sf := bigqueryConnectionTypedFields(&connectionpb.Connection{
		Properties: &connectionpb.Connection_SalesforceDataCloud{SalesforceDataCloud: &connectionpb.SalesforceDataCloudProperties{
			InstanceUri: "https://x.salesforce.com", TenantId: "t", Identity: "i",
		}},
	})
	assert.Equal(t, "https://x.salesforce.com", sf.salesforceInstanceUri)

	assert.Equal(t, bigqueryConnectionFields{}, bigqueryConnectionTypedFields(nil))
	assert.Equal(t, bigqueryConnectionFields{}, bigqueryConnectionTypedFields(&connectionpb.Connection{}))
}

func TestCloudSqlInstanceRef(t *testing.T) {
	p, n := cloudSqlInstanceRef("p1:us-central1:pg")
	assert.Equal(t, "p1", p)
	assert.Equal(t, "pg", n)
	p, n = cloudSqlInstanceRef("pg")
	assert.Equal(t, "", p)
	assert.Equal(t, "", n)
}

func TestSpannerDatabaseRef(t *testing.T) {
	p, i := spannerDatabaseRef("projects/p/instances/i/databases/d")
	assert.Equal(t, "p", p)
	assert.Equal(t, "i", i)
	p, _ = spannerDatabaseRef("projects/p/instances/i")
	assert.Equal(t, "", p)
}

func TestDataprocClusterRef(t *testing.T) {
	p, r, c := dataprocClusterRef("projects/p/regions/us-central1/clusters/hist")
	assert.Equal(t, []string{"p", "us-central1", "hist"}, []string{p, r, c})
	p, _, _ = dataprocClusterRef("projects/p/locations/us-central1/clusters/hist")
	assert.Equal(t, "", p)
}
