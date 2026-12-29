// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/directoryservice"
	dstypes "github.com/aws/aws-sdk-go-v2/service/directoryservice/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestDirectoryServiceDirectoryArn(t *testing.T) {
	cases := []struct {
		name        string
		region      string
		accountID   string
		directoryID string
		want        string
	}{
		{
			name:        "microsoft ad",
			region:      "us-east-1",
			accountID:   "123456789012",
			directoryID: "d-1234567890",
			want:        "arn:aws:ds:us-east-1:123456789012:directory/d-1234567890",
		},
		{
			name:        "other region",
			region:      "eu-central-1",
			accountID:   "210987654321",
			directoryID: "d-abcdef0123",
			want:        "arn:aws:ds:eu-central-1:210987654321:directory/d-abcdef0123",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, directoryServiceDirectoryArn(tc.region, tc.accountID, tc.directoryID))
		})
	}
}

func TestSharedDirectoryArgs(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	updated := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)

	t.Run("all fields", func(t *testing.T) {
		args := sharedDirectoryArgs("us-east-1", "d-1234567890", dstypes.SharedDirectory{
			OwnerAccountId:      aws.String("123456789012"),
			OwnerDirectoryId:    aws.String("d-1234567890"),
			SharedAccountId:     aws.String("210987654321"),
			SharedDirectoryId:   aws.String("d-abcdef0123"),
			ShareMethod:         dstypes.ShareMethodHandshake,
			ShareStatus:         dstypes.ShareStatusPendingAcceptance,
			ShareNotes:          aws.String("invite"),
			CreatedDateTime:     &created,
			LastUpdatedDateTime: &updated,
		})
		assert.Equal(t, "aws.directoryservice.directory.sharedDirectory/us-east-1/d-1234567890/210987654321", args["__id"].Value)
		assert.Equal(t, "210987654321", args["sharedAccountId"].Value)
		assert.Equal(t, "d-abcdef0123", args["sharedDirectoryId"].Value)
		assert.Equal(t, "HANDSHAKE", args["shareMethod"].Value)
		assert.Equal(t, "PendingAcceptance", args["shareStatus"].Value)
		assert.Equal(t, "invite", args["shareNotes"].Value)
		require.IsType(t, &time.Time{}, args["createdAt"].Value)
		assert.True(t, created.Equal(*args["createdAt"].Value.(*time.Time)))
		assert.True(t, updated.Equal(*args["updatedAt"].Value.(*time.Time)))
	})

	t.Run("unset optional fields", func(t *testing.T) {
		args := sharedDirectoryArgs("us-east-1", "d-1234567890", dstypes.SharedDirectory{
			SharedAccountId: aws.String("210987654321"),
			ShareMethod:     dstypes.ShareMethodOrganizations,
			ShareStatus:     dstypes.ShareStatusShared,
		})
		assert.Equal(t, "ORGANIZATIONS", args["shareMethod"].Value)
		assert.Equal(t, "Shared", args["shareStatus"].Value)
		assert.Nil(t, args["shareNotes"].Value)
		assert.Nil(t, args["sharedDirectoryId"].Value)
		assert.Nil(t, args["createdAt"].Value)
		assert.Nil(t, args["updatedAt"].Value)
	})
}

// directoryServiceStub answers Directory Service calls from fixed outputs and
// counts the calls. An operation without an output is a test failure.
func directoryServiceStub(t *testing.T, calls *int, outputs ...any) *plugin.Runtime {
	t.Helper()
	rt := testRuntime()
	rt.Connection = stubAwsConn(t, func(params any) (any, error) {
		if *calls >= len(outputs) {
			return nil, fmt.Errorf("unexpected call %T", params)
		}
		out := outputs[*calls]
		*calls++
		if err, ok := out.(error); ok {
			return nil, err
		}
		return out, nil
	})
	return rt
}

func testDirectory(rt *plugin.Runtime, dirType dstypes.DirectoryType) *mqlAwsDirectoryserviceDirectory {
	return &mqlAwsDirectoryserviceDirectory{
		MqlRuntime:  rt,
		DirectoryId: setString("d-1234567890"),
		Region:      setString("us-east-1"),
		Type:        setString(string(dirType)),
	}
}

func TestDirectoryServiceLists(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	// Synthetic: two pages of settings, one with an update that failed; no target showed this.
	t.Run("settings", func(t *testing.T) {
		calls := 0
		rt := directoryServiceStub(t, &calls,
			&directoryservice.DescribeSettingsOutput{
				NextToken: aws.String("next"),
				SettingEntries: []dstypes.SettingEntry{{
					Name: aws.String("TLS_1_0"), Type: aws.String("Protocol"), DataType: aws.String("Boolean"),
					AllowedValues: aws.String("[\"Enable\",\"Disable\"]"), AppliedValue: aws.String("Enable"), RequestedValue: aws.String("Disable"),
					RequestStatus: dstypes.DirectoryConfigurationStatusFailed, RequestStatusMessage: aws.String("failed"),
					LastRequestedDateTime: &created,
				}},
			},
			&directoryservice.DescribeSettingsOutput{SettingEntries: []dstypes.SettingEntry{{Name: aws.String("RC4")}}},
		)
		got := testDirectory(rt, dstypes.DirectoryTypeMicrosoftAd).GetSettings()
		require.NoError(t, got.Error)
		require.Len(t, got.Data, 2)
		tls := got.Data[0].(*mqlAwsDirectoryserviceDirectorySetting)
		assert.Equal(t, "TLS_1_0", tls.Name.Data)
		assert.Equal(t, "Protocol", tls.Type.Data)
		assert.Equal(t, "Boolean", tls.DataType.Data)
		assert.Equal(t, "Enable", tls.AppliedValue.Data)
		assert.Equal(t, "Disable", tls.RequestedValue.Data)
		assert.Equal(t, "Failed", tls.RequestStatus.Data)
		assert.Equal(t, "failed", tls.RequestStatusMessage.Data)
		assert.Equal(t, created, *tls.RequestedAt.Data)
		assert.True(t, tls.UpdatedAt.IsNull(), "an absent time is null")
		assert.Equal(t, "RC4", got.Data[1].(*mqlAwsDirectoryserviceDirectorySetting).Name.Data)
	})

	// Synthetic: one trust per selective authentication answer; no target showed this.
	t.Run("trusts", func(t *testing.T) {
		calls := 0
		rt := directoryServiceStub(t, &calls, &directoryservice.DescribeTrustsOutput{Trusts: []dstypes.Trust{
			{
				TrustId: aws.String("t-1"), RemoteDomainName: aws.String("corp.example.com"),
				TrustDirection: dstypes.TrustDirectionOneWayOutgoing, TrustType: dstypes.TrustTypeForest,
				TrustState: dstypes.TrustStateVerifyFailed, TrustStateReason: aws.String("no route"),
				SelectiveAuth: dstypes.SelectiveAuthEnabled, CreatedDateTime: &created,
			},
			{TrustId: aws.String("t-2"), SelectiveAuth: dstypes.SelectiveAuthDisabled},
			{TrustId: aws.String("t-3")},
		}})
		got := testDirectory(rt, dstypes.DirectoryTypeMicrosoftAd).GetTrusts()
		require.NoError(t, got.Error)
		require.Len(t, got.Data, 3)
		first := got.Data[0].(*mqlAwsDirectoryserviceDirectoryTrust)
		assert.Equal(t, "t-1", first.Id.Data)
		assert.Equal(t, "corp.example.com", first.RemoteDomainName.Data)
		assert.Equal(t, "One-Way: Outgoing", first.Direction.Data)
		assert.Equal(t, "Forest", first.Type.Data)
		assert.Equal(t, "VerifyFailed", first.State.Data)
		assert.Equal(t, "no route", first.StateReason.Data)
		assert.Equal(t, created, *first.CreatedAt.Data)
		assert.True(t, first.SelectiveAuthenticationEnabled.Data)
		second := got.Data[1].(*mqlAwsDirectoryserviceDirectoryTrust)
		assert.False(t, second.SelectiveAuthenticationEnabled.Data)
		assert.False(t, second.SelectiveAuthenticationEnabled.IsNull())
		assert.True(t, got.Data[2].(*mqlAwsDirectoryserviceDirectoryTrust).SelectiveAuthenticationEnabled.IsNull())
	})

	// Synthetic: a Simple AD directory; the stub fails on any call.
	t.Run("trusts of a directory type without them", func(t *testing.T) {
		calls := 0
		got := testDirectory(directoryServiceStub(t, &calls), dstypes.DirectoryTypeSimpleAd).GetTrusts()
		require.NoError(t, got.Error)
		assert.Empty(t, got.Data)
		assert.False(t, got.IsNull())
	})

	// Synthetic: one subscription.
	t.Run("logSubscriptions", func(t *testing.T) {
		calls := 0
		rt := directoryServiceStub(t, &calls, &directoryservice.ListLogSubscriptionsOutput{LogSubscriptions: []dstypes.LogSubscription{
			{LogGroupName: aws.String("/aws/directoryservice/d-1234567890"), SubscriptionCreatedDateTime: &created},
		}})
		got := testDirectory(rt, dstypes.DirectoryTypeMicrosoftAd).GetLogSubscriptions()
		require.NoError(t, got.Error)
		require.Len(t, got.Data, 1)
		sub := got.Data[0].(*mqlAwsDirectoryserviceDirectoryLogSubscription)
		assert.Equal(t, created, *sub.CreatedAt.Data)
		assert.Equal(t, "/aws/directoryservice/d-1234567890", sub.cacheLogGroupName)
		assert.Equal(t, "us-east-1", sub.cacheRegion)
	})

	// Synthetic: both methods, one of them enabled.
	t.Run("clientAuthenticationSettings", func(t *testing.T) {
		calls := 0
		rt := directoryServiceStub(t, &calls, &directoryservice.DescribeClientAuthenticationSettingsOutput{
			ClientAuthenticationSettingsInfo: []dstypes.ClientAuthenticationSettingInfo{
				{Type: dstypes.ClientAuthenticationTypeSmartCard, Status: dstypes.ClientAuthenticationStatusEnabled, LastUpdatedDateTime: &created},
				{Type: dstypes.ClientAuthenticationTypeSmartCardOrPassword, Status: dstypes.ClientAuthenticationStatusDisabled},
			},
		})
		got := testDirectory(rt, dstypes.DirectoryTypeAdConnector).GetClientAuthenticationSettings()
		require.NoError(t, got.Error)
		require.Len(t, got.Data, 2)
		smartCard := got.Data[0].(*mqlAwsDirectoryserviceDirectoryClientAuthenticationSetting)
		assert.Equal(t, "SmartCard", smartCard.Type.Data)
		assert.True(t, smartCard.Enabled.Data)
		assert.Equal(t, created, *smartCard.UpdatedAt.Data)
		assert.False(t, got.Data[1].(*mqlAwsDirectoryserviceDirectoryClientAuthenticationSetting).Enabled.Data)
	})

	// Synthetic: one LDAPS certificate.
	t.Run("certificates", func(t *testing.T) {
		calls := 0
		rt := directoryServiceStub(t, &calls, &directoryservice.ListCertificatesOutput{CertificatesInfo: []dstypes.CertificateInfo{
			{CertificateId: aws.String("c-1"), CommonName: aws.String("ca.example.com"), State: dstypes.CertificateStateRegistered, Type: dstypes.CertificateTypeClientLdaps, ExpiryDateTime: &created},
		}})
		got := testDirectory(rt, dstypes.DirectoryTypeMicrosoftAd).GetCertificates()
		require.NoError(t, got.Error)
		require.Len(t, got.Data, 1)
		cert := got.Data[0].(*mqlAwsDirectoryserviceDirectoryCertificate)
		assert.Equal(t, "c-1", cert.Id.Data)
		assert.Equal(t, "ca.example.com", cert.CommonName.Data)
		assert.Equal(t, "Registered", cert.State.Data)
		assert.Equal(t, "ClientLDAPS", cert.Type.Data)
		assert.Equal(t, created, *cert.NotAfter.Data)
	})
}

func TestDirectoryServiceClientLdaps(t *testing.T) {
	updated := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)

	// Synthetic: three fields answered by one call; the stub fails on a second.
	t.Run("enabled", func(t *testing.T) {
		calls := 0
		d := testDirectory(directoryServiceStub(t, &calls, &directoryservice.DescribeLDAPSSettingsOutput{
			LDAPSSettingsInfo: []dstypes.LDAPSSettingInfo{{LDAPSStatus: dstypes.LDAPSStatusEnabled, LastUpdatedDateTime: &updated}},
		}), dstypes.DirectoryTypeMicrosoftAd)
		assert.Equal(t, "Enabled", d.GetClientLdapsStatus().Data)
		assert.Equal(t, updated, *d.GetClientLdapsUpdatedAt().Data)
		reason := d.GetClientLdapsStatusReason()
		require.NoError(t, reason.Error)
		assert.True(t, reason.IsNull())
		assert.Equal(t, 1, calls)
	})

	// Synthetic: no LDAPS entry reported.
	t.Run("no settings", func(t *testing.T) {
		calls := 0
		got := testDirectory(directoryServiceStub(t, &calls, &directoryservice.DescribeLDAPSSettingsOutput{}), dstypes.DirectoryTypeMicrosoftAd).GetClientLdapsStatus()
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull())
	})
}

// Synthetic: UnsupportedOperationException is AWS's documented answer for a
// directory type the operation does not cover; no target showed this.
func TestDirectoryServiceUnsupportedType(t *testing.T) {
	enableStructuredErrors(t)
	unsupported := func() *mqlAwsDirectoryserviceDirectory {
		calls := 0
		return testDirectory(directoryServiceStub(t, &calls, awsAPIErr(400, "UnsupportedOperationException", "not supported for this directory type")), dstypes.DirectoryTypeMicrosoftAd)
	}
	settings := unsupported().GetSettings()
	require.NoError(t, settings.Error)
	assert.True(t, settings.IsNull())

	ldaps := unsupported().GetClientLdapsStatus()
	require.NoError(t, ldaps.Error)
	assert.True(t, ldaps.IsNull())

	for name, got := range map[string]*plugin.TValue[[]any]{
		"trusts":                       unsupported().GetTrusts(),
		"logSubscriptions":             unsupported().GetLogSubscriptions(),
		"clientAuthenticationSettings": unsupported().GetClientAuthenticationSettings(),
		"certificates":                 unsupported().GetCertificates(),
	} {
		require.NoError(t, got.Error, name)
		assert.False(t, got.IsNull(), name)
		assert.Empty(t, got.Data, name)
	}

	// Any other failure stays an error.
	calls := 0
	d := testDirectory(directoryServiceStub(t, &calls, awsAPIErr(500, "ServiceException", "internal")), dstypes.DirectoryTypeMicrosoftAd)
	assert.Error(t, d.GetSettings().Error)
}

// Synthetic: each read refused.
func TestDirectoryServiceRefusedReads(t *testing.T) {
	lists := map[string]func(*mqlAwsDirectoryserviceDirectory) *plugin.TValue[[]any]{
		"ds:DescribeSettings":                     (*mqlAwsDirectoryserviceDirectory).GetSettings,
		"ds:DescribeTrusts":                       (*mqlAwsDirectoryserviceDirectory).GetTrusts,
		"ds:ListLogSubscriptions":                 (*mqlAwsDirectoryserviceDirectory).GetLogSubscriptions,
		"ds:DescribeClientAuthenticationSettings": (*mqlAwsDirectoryserviceDirectory).GetClientAuthenticationSettings,
		"ds:ListCertificates":                     (*mqlAwsDirectoryserviceDirectory).GetCertificates,
	}
	for permission, read := range lists {
		t.Run(permission, func(t *testing.T) {
			testRefusedRead(t, permission, refuseAll, func(rt *plugin.Runtime) *plugin.TValue[[]any] {
				return read(testDirectory(rt, dstypes.DirectoryTypeMicrosoftAd))
			})
		})
	}
	t.Run("ds:DescribeLDAPSSettings", func(t *testing.T) {
		testRefusedRead(t, "ds:DescribeLDAPSSettings", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[string] {
			return testDirectory(rt, dstypes.DirectoryTypeMicrosoftAd).GetClientLdapsStatus()
		})
	})
}

func TestDirectoryServiceEventTopics(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	// Synthetic: a topic that was deleted in SNS; no target showed this.
	calls := 0
	rt := directoryServiceStub(t, &calls, &directoryservice.DescribeEventTopicsOutput{EventTopics: []dstypes.EventTopic{{
		TopicName: aws.String("alerts"), TopicArn: aws.String("arn:aws:sns:us-east-1:123456789012:alerts"),
		Status: dstypes.TopicStatusTopicNotFound, CreatedDateTime: &created,
	}}})
	got := testDirectory(rt, dstypes.DirectoryTypeMicrosoftAd).GetEventTopics()
	require.NoError(t, got.Error)
	require.Len(t, got.Data, 1)
	topic := got.Data[0].(*mqlAwsDirectoryserviceDirectoryEventTopic)
	assert.Equal(t, "aws.directoryservice.directory.eventTopic/us-east-1/d-1234567890/alerts", topic.MqlID())
	assert.Equal(t, "Topic not found", topic.Status.Data)
	assert.Equal(t, "arn:aws:sns:us-east-1:123456789012:alerts", aws.ToString(topic.cacheTopicArn))

	// Synthetic: the refusal of a role without ds:DescribeEventTopics.
	enableStructuredErrors(t)
	calls = 0
	rt = directoryServiceStub(t, &calls, awsAPIErr(400, "AccessDeniedException", "User is not authorized to perform: ds:DescribeEventTopics"))
	requireForbidden(t, testDirectory(rt, dstypes.DirectoryTypeMicrosoftAd).GetEventTopics().Error, "ds:DescribeEventTopics")
}

func TestDirectoryServiceSnapshotLimits(t *testing.T) {
	// Synthetic: a directory at its limit; no target showed this.
	t.Run("one call for three fields", func(t *testing.T) {
		calls := 0
		rt := directoryServiceStub(t, &calls, &directoryservice.GetSnapshotLimitsOutput{SnapshotLimits: &dstypes.SnapshotLimits{
			ManualSnapshotsCurrentCount: aws.Int32(5), ManualSnapshotsLimit: aws.Int32(5), ManualSnapshotsLimitReached: true,
		}})
		dir := testDirectory(rt, dstypes.DirectoryTypeMicrosoftAd)
		assert.Equal(t, int64(5), dir.GetManualSnapshotCount().Data)
		assert.Equal(t, int64(5), dir.GetManualSnapshotLimit().Data)
		assert.True(t, dir.GetManualSnapshotLimitReached().Data)
		assert.Equal(t, 1, calls)
	})

	// Synthetic: AD Connector has no snapshots; no target showed this.
	t.Run("unsupported", func(t *testing.T) {
		calls := 0
		rt := directoryServiceStub(t, &calls, &dstypes.UnsupportedOperationException{})
		dir := testDirectory(rt, dstypes.DirectoryTypeAdConnector)
		reached := dir.GetManualSnapshotLimitReached()
		require.NoError(t, reached.Error)
		assert.True(t, reached.IsNull(), "a directory without snapshots is not one below its limit")
		assert.True(t, dir.GetManualSnapshotLimit().IsNull())
	})

	// Synthetic: the refusal of a role without ds:GetSnapshotLimits.
	t.Run("refused", func(t *testing.T) {
		enableStructuredErrors(t)
		calls := 0
		rt := directoryServiceStub(t, &calls, awsAPIErr(400, "AccessDeniedException", "User is not authorized to perform: ds:GetSnapshotLimits"))
		requireForbidden(t, testDirectory(rt, dstypes.DirectoryTypeMicrosoftAd).GetManualSnapshotLimitReached().Error, "ds:GetSnapshotLimits")
	})
}
