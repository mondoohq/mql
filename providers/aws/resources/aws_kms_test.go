// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func TestKmsKeyFromRefEmptyRefIsNull(t *testing.T) {
	var state plugin.State
	key, err := kmsKeyFromRef(nil, "us-east-1", "", &state)
	assert.NoError(t, err)
	assert.Nil(t, key)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, state)
}

func TestNormalizeKmsKeyRef(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		region    string
		accountId string
		wantARN   string
		wantErr   string
	}{
		{
			name:      "full key ARN is returned as-is",
			input:     "arn:aws:kms:us-east-1:123456789012:key/7a4eb143-c07b-4e24-b0b7-f3abfdbbb2c2",
			region:    "us-west-2",
			accountId: "999999999999",
			wantARN:   "arn:aws:kms:us-east-1:123456789012:key/7a4eb143-c07b-4e24-b0b7-f3abfdbbb2c2",
		},
		{
			name:      "alias ARN is returned as-is",
			input:     "arn:aws:kms:us-east-1:123456789012:alias/my-key",
			region:    "us-east-1",
			accountId: "123456789012",
			wantARN:   "arn:aws:kms:us-east-1:123456789012:alias/my-key",
		},
		{
			name:      "single-region key ID is normalized to an ARN",
			input:     "7a4eb143-c07b-4e24-b0b7-f3abfdbbb2c2",
			region:    "us-east-1",
			accountId: "123456789012",
			wantARN:   "arn:aws:kms:us-east-1:123456789012:key/7a4eb143-c07b-4e24-b0b7-f3abfdbbb2c2",
		},
		{
			name:      "multi-region key ID is normalized to an ARN",
			input:     "mrk-1234abcd12ab34cd56ef1234567890ab",
			region:    "us-east-1",
			accountId: "123456789012",
			wantARN:   "arn:aws:kms:us-east-1:123456789012:key/mrk-1234abcd12ab34cd56ef1234567890ab",
		},
		{
			name:      "govcloud key ID uses govcloud partition",
			input:     "7a4eb143-c07b-4e24-b0b7-f3abfdbbb2c2",
			region:    "us-gov-west-1",
			accountId: "123456789012",
			wantARN:   "arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/7a4eb143-c07b-4e24-b0b7-f3abfdbbb2c2",
		},
		{
			name:      "china key ID uses china partition",
			input:     "7a4eb143-c07b-4e24-b0b7-f3abfdbbb2c2",
			region:    "cn-north-1",
			accountId: "123456789012",
			wantARN:   "arn:aws-cn:kms:cn-north-1:123456789012:key/7a4eb143-c07b-4e24-b0b7-f3abfdbbb2c2",
		},
		{
			name:      "bare key ID with empty region returns error",
			input:     "7a4eb143-c07b-4e24-b0b7-f3abfdbbb2c2",
			region:    "",
			accountId: "123456789012",
			wantErr:   "cannot normalize KMS key ID",
		},
		{
			name:      "bare key ID with empty account returns error",
			input:     "7a4eb143-c07b-4e24-b0b7-f3abfdbbb2c2",
			region:    "us-east-1",
			accountId: "",
			wantErr:   "cannot normalize KMS key ID",
		},
		{
			name:      "non-KMS ARN returns error",
			input:     "arn:aws:s3:::my-bucket",
			region:    "us-east-1",
			accountId: "123456789012",
			wantErr:   "expected a KMS key or alias ARN",
		},
		{
			name:      "alias name requires DescribeKey resolution",
			input:     "alias/my-key",
			region:    "us-east-1",
			accountId: "123456789012",
			wantErr:   "invalid KMS key reference",
		},
		{
			name:      "invalid input returns error",
			input:     "not-a-valid-key-ref",
			region:    "us-east-1",
			accountId: "123456789012",
			wantErr:   "invalid KMS key reference",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeKmsKeyRef(tt.input, tt.region, tt.accountId)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantARN, got.String())
		})
	}
}

func TestIsKmsKeyID(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{name: "single-region key ID", input: "7a4eb143-c07b-4e24-b0b7-f3abfdbbb2c2", want: true},
		{name: "multi-region key ID", input: "mrk-1234abcd12ab34cd56ef1234567890ab", want: true},
		{name: "alias name", input: "alias/my-key", want: false},
		{name: "garbage", input: "not-a-key", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isKmsKeyID(tt.input))
		})
	}
}

func TestExtractKmsKeyId(t *testing.T) {
	assert.Equal(t, "7a4eb143-c07b-4e24-b0b7-f3abfdbbb2c2", extractKmsKeyId("key/7a4eb143-c07b-4e24-b0b7-f3abfdbbb2c2"))
	assert.Equal(t, "mrk-1234abcd12ab34cd56ef1234567890ab", extractKmsKeyId("key/mrk-1234abcd12ab34cd56ef1234567890ab"))
	assert.Equal(t, "alias/my-key", extractKmsKeyId("alias/my-key"))
}

// The tests below cover a KMS key whose material lives in a CloudHSM custom key
// store: the rotation status AWS will not report for it, the key store behind
// it, and the cluster that may be gone while the key and the store remain.
//
// Measured, eu-central-1, on a symmetric key created in a CloudHSM key store
// (two hsm2m.medium HSMs, FIPS mode), read with the AWS CLI:
//   - 2026-11-22, cluster already deleted: the rotation read fails with
//     UnsupportedOperationException, the key and its disconnected store both
//     keep the cluster ID, and the cluster list no longer has that cluster.
//   - 2026-12-24, the whole life of one key: while the store was CONNECTED and
//     the cluster ACTIVE, GetKeyRotationStatus answered HTTP 400
//     UnsupportedOperationException with the message used below. After the
//     store was disconnected and the cluster deleted, DescribeKey and
//     DescribeCustomKeyStores still returned the cluster ID, the store read
//     DISCONNECTED with no connection error code, DescribeClusters returned
//     no clusters at all, and the rotation read failed the same way, also
//     with the key in PendingDeletion.
//
// Synthetic: every ID, name and certificate in the fixtures, and the cases a
// single key could not show (a denied or empty DescribeCustomKeyStores answer,
// a throttle, a key outside a key store, another account's cluster in the
// list).

const (
	testKmsRegion       = "eu-central-1"
	testKmsStoreID      = "cks-1234567890abcdef0"
	testKmsStoreName    = "example-cloudhsm"
	testKmsClusterID    = "cluster-abcdefghijk"
	testKmsHsmKeyArn    = "arn:aws:kms:eu-central-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	testKmsTrustAnchor  = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
	testKmsDescribeCall = "*kms.DescribeCustomKeyStoresInput"
)

type kmsStub struct {
	out any
	err error
}

// stubKmsConn returns a connection whose KMS clients answer from stubs instead
// of the network, and counts the calls per operation. The middleware
// short-circuits at the Initialize step, before serialization, signing, and
// transport, so no credentials are needed.
func stubKmsConn(t *testing.T, stubs map[string]kmsStub, calls map[string]int) *connection.AwsConnection {
	t.Helper()
	apiOption := func(s *middleware.Stack) error {
		return s.Initialize.Add(middleware.InitializeMiddlewareFunc("mqlKmsTestStub",
			func(ctx context.Context, in middleware.InitializeInput, next middleware.InitializeHandler) (
				middleware.InitializeOutput, middleware.Metadata, error,
			) {
				key := fmt.Sprintf("%T", in.Parameters)
				calls[key]++
				stub, ok := stubs[key]
				if !ok {
					return middleware.InitializeOutput{}, middleware.Metadata{},
						fmt.Errorf("test called unstubbed KMS operation %s", key)
				}
				if stub.err != nil {
					return middleware.InitializeOutput{}, middleware.Metadata{}, stub.err
				}
				return middleware.InitializeOutput{Result: stub.out}, middleware.Metadata{}, nil
			}), middleware.Before)
	}
	return connection.NewTestConnection(aws.Config{
		Region:     testKmsRegion,
		APIOptions: []func(*middleware.Stack) error{apiOption},
	})
}

// kmsRotationUnsupportedErr is what GetKeyRotationStatus answers for a key in
// a custom key store.
//
// Measured: the status code, the error code and the message text ("<key ARN>
// origin is AWS_CLOUDHSM which is not valid for this operation."), on a key
// with origin AWS_CLOUDHSM, 2026-12-24. Synthetic: the key ARN, and the
// wrapping, which follows the shape the SDK gives a modeled KMS error.
func kmsRotationUnsupportedErr() error {
	return &awshttp.ResponseError{
		ResponseError: &smithyhttp.ResponseError{
			Response: &smithyhttp.Response{Response: &http.Response{StatusCode: 400}},
			Err: &kmstypes.UnsupportedOperationException{
				Message: aws.String(testKmsHsmKeyArn + " origin is AWS_CLOUDHSM which is not valid for this operation."),
			},
		},
	}
}

func testKmsStoreEntry() kmstypes.CustomKeyStoresListEntry {
	created := time.Date(2026, 11, 22, 9, 30, 0, 0, time.UTC)
	return kmstypes.CustomKeyStoresListEntry{
		CustomKeyStoreId:       aws.String(testKmsStoreID),
		CustomKeyStoreName:     aws.String(testKmsStoreName),
		CustomKeyStoreType:     kmstypes.CustomKeyStoreTypeAwsCloudhsm,
		ConnectionState:        kmstypes.ConnectionStateTypeDisconnected,
		CreationDate:           &created,
		CloudHsmClusterId:      aws.String(testKmsClusterID),
		TrustAnchorCertificate: aws.String(testKmsTrustAnchor),
	}
}

// testCloudHsmKey is a key in a CloudHSM custom key store with its metadata
// already read, so the accessors under test make no DescribeKey call.
func testCloudHsmKey(rt *plugin.Runtime) *mqlAwsKmsKey {
	key := &mqlAwsKmsKey{
		MqlRuntime: rt,
		Arn:        setString(testKmsHsmKeyArn),
		Region:     setString(testKmsRegion),
	}
	key.cachedKeyMetadata = &kmstypes.KeyMetadata{
		Origin:            kmstypes.OriginTypeAwsCloudhsm,
		CustomKeyStoreId:  aws.String(testKmsStoreID),
		CloudHsmClusterId: aws.String(testKmsClusterID),
	}
	return key
}

// seedCloudhsmClusters puts the account's cluster list into the runtime, so
// resolving a cluster ID reads it from there instead of calling CloudHSM.
func seedCloudhsmClusters(t *testing.T, rt *plugin.Runtime, clusterIDs ...string) []*mqlAwsCloudhsmCluster {
	t.Helper()
	clusters := []*mqlAwsCloudhsmCluster{}
	list := []any{}
	for _, id := range clusterIDs {
		res, err := CreateResource(rt, ResourceAwsCloudhsmCluster, map[string]*llx.RawData{
			"__id":      llx.StringData(id),
			"clusterId": llx.StringData(id),
		})
		require.NoError(t, err)
		clusters = append(clusters, res.(*mqlAwsCloudhsmCluster))
		list = append(list, res)
	}
	_, err := CreateResource(rt, ResourceAwsCloudhsm, map[string]*llx.RawData{
		"clusters": llx.ArrayData(list, types.Resource(ResourceAwsCloudhsmCluster)),
	})
	require.NoError(t, err)
	return clusters
}

func TestKmsRotationUnsupportedErrIsClassified(t *testing.T) {
	assert.True(t, isKmsRotationUnsupportedError(kmsRotationUnsupportedErr()),
		"the fixture must be the shape the production classifier recognizes")
	assert.False(t, isKmsRotationUnsupportedError(kmsDeniedErr("kms:GetKeyRotationStatus")),
		"a denial leaves rotation unknown, it does not say the key cannot rotate")
	assert.False(t, isKmsRotationUnsupportedError(kmsThrottleErr()))
	assert.False(t, isKmsRotationUnsupportedError(nil))
	assert.False(t, Is400AccessDeniedError(kmsRotationUnsupportedErr()),
		"an unsupported operation is not a denial")
}

func TestKmsRotationReadingFromUnsupportedOperation(t *testing.T) {
	got, err := kmsRotationReadingFrom(nil, kmsRotationUnsupportedErr())
	require.NoError(t, err, "a key KMS cannot rotate must not fail the query")
	assert.True(t, got.known, "AWS answered: this key does not rotate")
	assert.False(t, got.enabled)
	assert.Nil(t, got.periodDays)
	assert.Nil(t, got.nextRotationAt)
	assert.Nil(t, got.onDemandRotationStartedAt)
}

// The four rotation fields of a CloudHSM key, read through the SDK client: one
// GetKeyRotationStatus call that AWS answers with UnsupportedOperationException.
func TestKmsRotationFieldsOfACloudHsmKey(t *testing.T) {
	calls := map[string]int{}
	rt := testRuntime()
	rt.Connection = stubKmsConn(t, map[string]kmsStub{
		"*kms.GetKeyRotationStatusInput": {err: kmsRotationUnsupportedErr()},
	}, calls)
	key := testCloudHsmKey(rt)

	enabled, err := key.keyRotationEnabled()
	require.NoError(t, err)
	assert.False(t, enabled)
	assert.False(t, key.KeyRotationEnabled.IsNull(),
		"rotation is off for this key, which is a measured false and not an unknown")

	period, err := key.rotationPeriodInDays()
	require.NoError(t, err)
	assert.Equal(t, int64(0), period)
	assert.True(t, key.RotationPeriodInDays.IsNull(), "a key that does not rotate has no period")

	next, err := key.nextRotationAt()
	require.NoError(t, err)
	assert.Nil(t, next)

	onDemand, err := key.onDemandRotationStartedAt()
	require.NoError(t, err)
	assert.Nil(t, onDemand)

	assert.Equal(t, 1, calls["*kms.GetKeyRotationStatusInput"], "the answer is cached across the four fields")
}

// Any other failure still fails the field: nothing about the key was learned.
func TestKmsRotationFieldsStillFailOnOtherErrors(t *testing.T) {
	rt := testRuntime()
	rt.Connection = stubKmsConn(t, map[string]kmsStub{
		"*kms.GetKeyRotationStatusInput": {err: kmsThrottleErr()},
	}, map[string]int{})

	_, err := testCloudHsmKey(rt).keyRotationEnabled()
	require.Error(t, err)
}

// The regression: aws.kms.key.customKeyStore used to hand the init three
// arguments, which the init takes for a complete resource. It created the
// store without calling DescribeCustomKeyStores, with every field but the ID
// and the region unset, and that empty store then answered for the ID
// everywhere else in the scan.
func TestKmsKeyCustomKeyStoreIsDescribed(t *testing.T) {
	calls := map[string]int{}
	rt := testRuntime()
	rt.Connection = stubKmsConn(t, map[string]kmsStub{
		testKmsDescribeCall: {out: &kms.DescribeCustomKeyStoresOutput{
			CustomKeyStores: []kmstypes.CustomKeyStoresListEntry{testKmsStoreEntry()},
		}},
	}, calls)

	store, err := testCloudHsmKey(rt).customKeyStore()
	require.NoError(t, err)
	require.NotNil(t, store)

	assert.Equal(t, kmsCustomKeyStoreID(testKmsRegion, testKmsStoreID), store.MqlID())
	assert.Equal(t, testKmsStoreID, store.CustomKeyStoreId.Data)
	assert.Equal(t, testKmsRegion, store.Region.Data)
	assert.Equal(t, testKmsStoreName, store.CustomKeyStoreName.Data)
	assert.Equal(t, "AWS_CLOUDHSM", store.CustomKeyStoreType.Data)
	assert.Equal(t, "DISCONNECTED", store.ConnectionState.Data)
	assert.Equal(t, testKmsClusterID, store.CloudHsmClusterId.Data)
	assert.Equal(t, testKmsTrustAnchor, store.TrustAnchorCertificate.Data)
	require.NotNil(t, store.CreationDate.Data)
	assert.Equal(t, 2026, store.CreationDate.Data.Year())
	for name, state := range map[string]plugin.State{
		"customKeyStoreName":     store.CustomKeyStoreName.State,
		"customKeyStoreType":     store.CustomKeyStoreType.State,
		"connectionState":        store.ConnectionState.State,
		"connectionErrorCode":    store.ConnectionErrorCode.State,
		"creationDate":           store.CreationDate.State,
		"cloudHsmClusterId":      store.CloudHsmClusterId.State,
		"trustAnchorCertificate": store.TrustAnchorCertificate.State,
		"xksProxyConfiguration":  store.XksProxyConfiguration.State,
	} {
		assert.NotZero(t, state&plugin.StateIsSet, "%s must be set from the DescribeCustomKeyStores answer", name)
	}

	// A second key in the same store reuses the resource instead of asking again.
	again, err := testCloudHsmKey(rt).customKeyStore()
	require.NoError(t, err)
	assert.Same(t, store, again)
	assert.Equal(t, 1, calls[testKmsDescribeCall])
}

// A store that aws.kms.customKeyStores already listed is returned from the
// cache, complete, without another call.
func TestKmsKeyCustomKeyStoreUsesTheListedStore(t *testing.T) {
	calls := map[string]int{}
	rt := testRuntime()
	rt.Connection = stubKmsConn(t, map[string]kmsStub{}, calls)

	listed, err := newMqlAwsKmsCustomKeyStore(rt, testKmsRegion, testKmsStoreEntry())
	require.NoError(t, err)

	store, err := testCloudHsmKey(rt).customKeyStore()
	require.NoError(t, err)
	assert.Same(t, listed, store)
	assert.Equal(t, testKmsStoreName, store.CustomKeyStoreName.Data)
	assert.Empty(t, calls)
}

// The other order, which the regression broke: the key's store is resolved
// first and the list afterwards. The listed store must be the complete one.
func TestKmsCustomKeyStoreListedAfterTheKeyIsComplete(t *testing.T) {
	rt := testRuntime()
	rt.Connection = stubKmsConn(t, map[string]kmsStub{
		testKmsDescribeCall: {out: &kms.DescribeCustomKeyStoresOutput{
			CustomKeyStores: []kmstypes.CustomKeyStoresListEntry{testKmsStoreEntry()},
		}},
	}, map[string]int{})

	fromKey, err := testCloudHsmKey(rt).customKeyStore()
	require.NoError(t, err)

	listed, err := newMqlAwsKmsCustomKeyStore(rt, testKmsRegion, testKmsStoreEntry())
	require.NoError(t, err)
	assert.Same(t, fromKey, listed)
	assert.Equal(t, testKmsStoreName, listed.(*mqlAwsKmsCustomKeyStore).CustomKeyStoreName.Data)
	assert.True(t, listed.(*mqlAwsKmsCustomKeyStore).TrustAnchorCertificate.IsSet())
}

// When the store cannot be described, the key still points at a store resource
// that carries the ID and the region under the store's own cache ID, not under
// an empty ID that every unreadable store would share.
func TestKmsKeyCustomKeyStoreThatCannotBeDescribed(t *testing.T) {
	for name, stub := range map[string]kmsStub{
		"denied":    {err: awsAPIErr(400, "AccessDeniedException", "User is not authorized to perform: kms:DescribeCustomKeyStores")},
		"not found": {out: &kms.DescribeCustomKeyStoresOutput{}},
	} {
		t.Run(name, func(t *testing.T) {
			rt := testRuntime()
			rt.Connection = stubKmsConn(t, map[string]kmsStub{testKmsDescribeCall: stub}, map[string]int{})

			store, err := testCloudHsmKey(rt).customKeyStore()
			require.NoError(t, err)
			require.NotNil(t, store)
			assert.Equal(t, kmsCustomKeyStoreID(testKmsRegion, testKmsStoreID), store.MqlID())
			assert.Equal(t, testKmsStoreID, store.CustomKeyStoreId.Data)
			assert.Equal(t, testKmsRegion, store.Region.Data)
			assert.False(t, store.CustomKeyStoreName.IsSet())
		})
	}

	t.Run("any other failure is returned", func(t *testing.T) {
		rt := testRuntime()
		rt.Connection = stubKmsConn(t, map[string]kmsStub{testKmsDescribeCall: {err: kmsThrottleErr()}}, map[string]int{})

		_, err := testCloudHsmKey(rt).customKeyStore()
		require.Error(t, err)
	})
}

func TestKmsKeyWithoutCustomKeyStore(t *testing.T) {
	rt := testRuntime()
	rt.Connection = stubKmsConn(t, map[string]kmsStub{}, map[string]int{})
	key := testCloudHsmKey(rt)
	key.cachedKeyMetadata = &kmstypes.KeyMetadata{Origin: kmstypes.OriginTypeAwsKms}

	store, err := key.customKeyStore()
	require.NoError(t, err)
	assert.Nil(t, store)
	assert.True(t, key.CustomKeyStore.IsNull())

	cluster, err := key.cloudHsmCluster()
	require.NoError(t, err)
	assert.Nil(t, cluster)
	assert.True(t, key.CloudHsmCluster.IsNull())
}

// A CloudHSM cluster can be deleted while the custom key store and its keys
// stay, both still naming the cluster ID. Every path from a key to the cluster
// must then answer null instead of failing the query.
func TestKmsCloudHsmClusterThatNoLongerExists(t *testing.T) {
	rt := testRuntime()
	rt.Connection = stubKmsConn(t, map[string]kmsStub{}, map[string]int{})
	seedCloudhsmClusters(t, rt, "cluster-someoneelse")

	t.Run("aws.kms.key.cloudHsmCluster", func(t *testing.T) {
		key := testCloudHsmKey(rt)
		cluster, err := key.cloudHsmCluster()
		require.NoError(t, err)
		assert.Nil(t, cluster)
		assert.True(t, key.CloudHsmCluster.IsNull())
	})

	t.Run("aws.kms.customKeyStore.cloudHsmCluster", func(t *testing.T) {
		res, err := newMqlAwsKmsCustomKeyStore(rt, testKmsRegion, testKmsStoreEntry())
		require.NoError(t, err)
		store := res.(*mqlAwsKmsCustomKeyStore)

		cluster, err := store.cloudHsmCluster()
		require.NoError(t, err)
		assert.Nil(t, cluster)
		assert.True(t, store.CloudHsmCluster.IsNull())
		assert.Equal(t, testKmsClusterID, store.CloudHsmClusterId.Data, "the ID stays readable")
	})
}

// The two states one key went through, see the header: its store connected to
// a running cluster, then the store disconnected and the cluster deleted.
func TestKmsCloudHsmKeyBeforeAndAfterItsClusterIsDeleted(t *testing.T) {
	tests := []struct {
		name            string
		connectionState kmstypes.ConnectionStateType
		// listed is the account's cluster list.
		listed      []string
		wantCluster bool
	}{
		{
			// Measured: store CONNECTED, cluster ACTIVE and the only one listed.
			name:            "store connected, cluster running",
			connectionState: kmstypes.ConnectionStateTypeConnected,
			listed:          []string{testKmsClusterID},
			wantCluster:     true,
		},
		{
			// Measured: store DISCONNECTED, DescribeClusters returns nothing.
			name:            "store disconnected, cluster deleted",
			connectionState: kmstypes.ConnectionStateTypeDisconnected,
			listed:          nil,
			wantCluster:     false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry := testKmsStoreEntry()
			entry.ConnectionState = tt.connectionState
			rt := testRuntime()
			rt.Connection = stubKmsConn(t, map[string]kmsStub{
				"*kms.GetKeyRotationStatusInput": {err: kmsRotationUnsupportedErr()},
				testKmsDescribeCall: {out: &kms.DescribeCustomKeyStoresOutput{
					CustomKeyStores: []kmstypes.CustomKeyStoresListEntry{entry},
				}},
			}, map[string]int{})
			seedCloudhsmClusters(t, rt, tt.listed...)
			key := testCloudHsmKey(rt)

			enabled, err := key.keyRotationEnabled()
			require.NoError(t, err)
			assert.False(t, enabled)

			store, err := key.customKeyStore()
			require.NoError(t, err)
			require.NotNil(t, store)
			assert.Equal(t, string(tt.connectionState), store.ConnectionState.Data)
			assert.Equal(t, testKmsClusterID, store.CloudHsmClusterId.Data, "the store keeps the cluster ID")
			assert.Empty(t, store.ConnectionErrorCode.Data, "no connection error in either state")

			viaKey, err := key.cloudHsmCluster()
			require.NoError(t, err)
			viaStore, err := store.cloudHsmCluster()
			require.NoError(t, err)
			if !tt.wantCluster {
				assert.Nil(t, viaKey)
				assert.Nil(t, viaStore)
				assert.True(t, key.CloudHsmCluster.IsNull())
				assert.True(t, store.CloudHsmCluster.IsNull())
				return
			}
			require.NotNil(t, viaKey)
			assert.Equal(t, testKmsClusterID, viaKey.ClusterId.Data)
			assert.Same(t, viaKey, viaStore, "key and store name the same cluster")
		})
	}
}

func TestKmsCloudHsmClusterThatExists(t *testing.T) {
	rt := testRuntime()
	rt.Connection = stubKmsConn(t, map[string]kmsStub{}, map[string]int{})
	want := seedCloudhsmClusters(t, rt, "cluster-someoneelse", testKmsClusterID)[1]

	key := testCloudHsmKey(rt)
	cluster, err := key.cloudHsmCluster()
	require.NoError(t, err)
	assert.Same(t, want, cluster)
	assert.False(t, key.CloudHsmCluster.IsNull())

	res, err := newMqlAwsKmsCustomKeyStore(rt, testKmsRegion, testKmsStoreEntry())
	require.NoError(t, err)
	cluster, err = res.(*mqlAwsKmsCustomKeyStore).cloudHsmCluster()
	require.NoError(t, err)
	assert.Same(t, want, cluster)
}

// The lookup arguments are what keeps the init on its lookup path; see
// kmsCustomKeyStoreLookupArgs.
func TestKmsCustomKeyStoreLookupArgs(t *testing.T) {
	args := kmsCustomKeyStoreLookupArgs(testKmsRegion, testKmsStoreID)
	assert.Len(t, args, 2)
	assert.Equal(t, testKmsStoreID, args["customKeyStoreId"].Value)
	assert.Equal(t, testKmsRegion, args["region"].Value)
}

func grantFor(grantee, keyArn string) *mqlAwsKmsGrant {
	g := &mqlAwsKmsGrant{GranteePrincipal: setString(grantee)}
	g.cacheKeyArn = keyArn
	return g
}

func TestKmsGrantGranteeAccount(t *testing.T) {
	const keyArn = "arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	// Synthetic: grantee values in the forms the ListGrants reference gives
	// for GranteePrincipal (an IAM user or role, an assumed-role session, a
	// service principal); no target showed these.
	for _, tc := range []struct {
		name        string
		grantee     string
		wantAccount string
		wantCross   bool
		wantNull    bool
	}{
		{"role of the key's account", "arn:aws:iam::111122223333:role/keyUserRole", "111122223333", false, false},
		{"user of the key's account", "arn:aws:iam::111122223333:user/alice", "111122223333", false, false},
		{"role of another account", "arn:aws:iam::444455556666:role/partner", "444455556666", true, false},
		{"root of another account", "arn:aws:iam::444455556666:root", "444455556666", true, false},
		{"session of a role of another account", "arn:aws:sts::444455556666:assumed-role/partner/session", "444455556666", true, false},
		{"role in another partition", "arn:aws-us-gov:iam::444455556666:role/partner", "444455556666", true, false},
		{"service principal", "dynamodb.us-west-2.amazonaws.com", "", false, true},
		{"no grantee", "", "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := grantFor(tc.grantee, keyArn)
			account, err := g.granteeAccountId()
			require.NoError(t, err)
			assert.Equal(t, tc.wantAccount, account)
			assert.Equal(t, tc.wantNull, g.GranteeAccountId.IsNull())

			cross, err := g.crossAccount()
			require.NoError(t, err)
			assert.Equal(t, tc.wantCross, cross)
			assert.Equal(t, tc.wantNull, g.CrossAccount.IsNull())
		})
	}

	// Synthetic: a grant whose key is not known. The grantee's account has
	// nothing to be compared with, so the answer is null and not false.
	for _, keyArn := range []string{"", "not-an-arn", "arn:aws:kms:us-west-2::key/k"} {
		t.Run("key "+keyArn, func(t *testing.T) {
			g := grantFor("arn:aws:iam::444455556666:role/partner", keyArn)
			cross, err := g.crossAccount()
			require.NoError(t, err)
			assert.False(t, cross)
			assert.True(t, g.CrossAccount.IsNull())
		})
	}
}

func TestKmsGrantRoleArgs(t *testing.T) {
	const account = "111122223333"
	// Synthetic: grantee values of each kind; no target showed these.
	for _, tc := range []struct {
		name    string
		grantee string
		account string
		wantKey string
		wantVal string
	}{
		{"role", "arn:aws:iam::111122223333:role/keyUserRole", account, "arn", "arn:aws:iam::111122223333:role/keyUserRole"},
		{"role with a path", "arn:aws:iam::111122223333:role/service-role/keyUserRole", account, "arn", "arn:aws:iam::111122223333:role/service-role/keyUserRole"},
		{"session of a role", "arn:aws:sts::111122223333:assumed-role/keyUserRole/i-0123456789abcdef0", account, "name", "keyUserRole"},
		{"role of another account", "arn:aws:iam::444455556666:role/keyUserRole", account, "", ""},
		{"session of a role of another account", "arn:aws:sts::444455556666:assumed-role/keyUserRole/s", account, "", ""},
		{"user", "arn:aws:iam::111122223333:user/alice", account, "", ""},
		{"root", "arn:aws:iam::111122223333:root", account, "", ""},
		{"service principal", "dynamodb.us-west-2.amazonaws.com", account, "", ""},
		{"scanned account unknown", "arn:aws:iam::111122223333:role/keyUserRole", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := kmsGrantRoleArgs(tc.grantee, tc.account)
			if tc.wantKey == "" {
				assert.Nil(t, args)
				return
			}
			require.Len(t, args, 1)
			require.Contains(t, args, tc.wantKey)
			assert.Equal(t, tc.wantVal, args[tc.wantKey].Value)
		})
	}
}
