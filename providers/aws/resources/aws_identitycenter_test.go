// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/identitystore"
	idstoretypes "github.com/aws/aws-sdk-go-v2/service/identitystore/types"
	"github.com/aws/aws-sdk-go-v2/service/ssoadmin"
	ssotypes "github.com/aws/aws-sdk-go-v2/service/ssoadmin/types"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// instance() returns null when the application's parent-instance pointer wasn't
// cached (e.g. the application was constructed via NewResource rather than
// listed under an instance).
func TestIdentitycenterApplicationInstanceNullWhenCacheEmpty(t *testing.T) {
	a := &mqlAwsIdentitycenterApplication{}
	got, err := a.instance()
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.True(t, a.Instance.IsNull())
	assert.True(t, a.Instance.IsSet())
}

// fakeListInstances answers ListInstances per region scope and records the
// scopes it was asked for.
type fakeListInstances struct {
	byScope map[ssotypes.RegionScope][]ssotypes.InstanceMetadata
	errs    map[ssotypes.RegionScope]error
	// pages splits each scope's answer into pages of this size (0: one page)
	pages  int
	scopes []ssotypes.RegionScope
}

func (f *fakeListInstances) ListInstances(_ context.Context, in *ssoadmin.ListInstancesInput, _ ...func(*ssoadmin.Options)) (*ssoadmin.ListInstancesOutput, error) {
	f.scopes = append(f.scopes, in.RegionScope)
	if err := f.errs[in.RegionScope]; err != nil {
		return nil, err
	}
	all := f.byScope[in.RegionScope]
	start := 0
	if in.NextToken != nil {
		for i, inst := range all {
			if aws.ToString(inst.InstanceArn) == *in.NextToken {
				start = i
			}
		}
	}
	end := len(all)
	if f.pages > 0 && start+f.pages < end {
		end = start + f.pages
	}
	out := &ssoadmin.ListInstancesOutput{Instances: all[start:end]}
	if end < len(all) {
		out.NextToken = all[end].InstanceArn
	}
	return out, nil
}

// Measured: `aws sso-admin list-instances` on 2026-10-30 from a member account
// whose default region is us-west-2. The default (CURRENT_REGION) scope
// returned no instances; --region-scope ALL_REGIONS returned the organization
// instance with PrimaryRegion us-east-1. ARN, identity store and account ids
// are replaced.
var measuredUsEast1Instance = ssotypes.InstanceMetadata{
	InstanceArn:     aws.String("arn:aws:sso:::instance/ssoins-0000000000000000"),
	IdentityStoreId: aws.String("d-0000000000"),
	OwnerAccountId:  aws.String("000000000000"),
	Status:          ssotypes.InstanceStatusActive,
	PrimaryRegion:   aws.String("us-east-1"),
	Regions: []ssotypes.RegionMetadata{{
		RegionName:      aws.String("us-east-1"),
		Status:          ssotypes.RegionStatusActive,
		IsPrimaryRegion: true,
	}},
}

func TestListIdentitycenterInstancesAllRegions(t *testing.T) {
	f := &fakeListInstances{byScope: map[ssotypes.RegionScope][]ssotypes.InstanceMetadata{
		"":                             nil,
		ssotypes.RegionScopeAllRegions: {measuredUsEast1Instance},
	}}
	got, err := listIdentitycenterInstances(context.Background(), f)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "us-east-1", aws.ToString(got[0].PrimaryRegion))
	assert.Equal(t, []ssotypes.RegionScope{ssotypes.RegionScopeAllRegions}, f.scopes)
}

// Synthetic: pagination across the ALL_REGIONS walk; no target had more than
// one instance.
func TestListIdentitycenterInstancesPaginates(t *testing.T) {
	second := measuredUsEast1Instance
	second.InstanceArn = aws.String("arn:aws:sso:::instance/ssoins-1111111111111111")
	second.PrimaryRegion = aws.String("eu-central-1")
	f := &fakeListInstances{
		byScope: map[ssotypes.RegionScope][]ssotypes.InstanceMetadata{
			ssotypes.RegionScopeAllRegions: {measuredUsEast1Instance, second},
		},
		pages: 1,
	}
	got, err := listIdentitycenterInstances(context.Background(), f)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "eu-central-1", aws.ToString(got[1].PrimaryRegion))
}

// Synthetic: an endpoint that rejects RegionScope as invalid input; no target
// showed this (GovCloud and China were not reachable).
func TestListIdentitycenterInstancesFallsBackWhenScopeRejected(t *testing.T) {
	f := &fakeListInstances{
		byScope: map[ssotypes.RegionScope][]ssotypes.InstanceMetadata{
			"": {measuredUsEast1Instance},
		},
		errs: map[ssotypes.RegionScope]error{
			ssotypes.RegionScopeAllRegions: &ssotypes.ValidationException{Message: aws.String("unknown parameter regionScope")},
		},
	}
	got, err := listIdentitycenterInstances(context.Background(), f)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, []ssotypes.RegionScope{ssotypes.RegionScopeAllRegions, ""}, f.scopes)
}

// Synthetic: a denial must surface to the caller, not trigger a second call
// that would mask it.
func TestListIdentitycenterInstancesDoesNotRetryDenied(t *testing.T) {
	denied := &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "not authorized"}
	f := &fakeListInstances{errs: map[ssotypes.RegionScope]error{
		ssotypes.RegionScopeAllRegions: denied,
	}}
	_, err := listIdentitycenterInstances(context.Background(), f)
	require.Error(t, err)
	assert.Equal(t, []ssotypes.RegionScope{ssotypes.RegionScopeAllRegions}, f.scopes)
}

func TestIsRegionScopeUnsupported(t *testing.T) {
	// Synthetic: error codes an endpoint answers with for a parameter it does not know.
	assert.True(t, isRegionScopeUnsupported(&ssotypes.ValidationException{Message: aws.String("bad")}))
	assert.True(t, isRegionScopeUnsupported(&smithy.GenericAPIError{Code: "SerializationException"}))
	// Synthetic: refusals and transport failures are not a missing parameter.
	assert.False(t, isRegionScopeUnsupported(&ssotypes.AccessDeniedException{Message: aws.String("denied")}))
	assert.False(t, isRegionScopeUnsupported(&ssotypes.ThrottlingException{Message: aws.String("slow down")}))
	assert.False(t, isRegionScopeUnsupported(errors.New("dial tcp: connection refused")))
}

// identitycenterDenied is the AccessDeniedException a role without the named
// permission gets back from sso-admin and identitystore.
func identitycenterDenied(action string) error {
	return awsAPIErr(400, "AccessDeniedException", "User is not authorized to perform: "+action)
}

// pagedFake serves fixed pages of T and fails the page at index deniedPage
// (-1: none) with err. NextToken is the index of the next page.
type pagedFake[T any] struct {
	pages      [][]T
	deniedPage int
	err        error
	calls      int
}

func (f *pagedFake[T]) page(token *string) ([]T, *string, error) {
	f.calls++
	i := 0
	if token != nil {
		i, _ = strconv.Atoi(*token)
	}
	if i == f.deniedPage {
		return nil, nil, f.err
	}
	var next *string
	if i+1 < len(f.pages) {
		next = aws.String(strconv.Itoa(i + 1))
	}
	if i >= len(f.pages) {
		return nil, nil, nil
	}
	return f.pages[i], next, nil
}

type fakeListUsers struct{ pagedFake[idstoretypes.User] }

func (f *fakeListUsers) ListUsers(_ context.Context, in *identitystore.ListUsersInput, _ ...func(*identitystore.Options)) (*identitystore.ListUsersOutput, error) {
	users, next, err := f.page(in.NextToken)
	if err != nil {
		return nil, err
	}
	return &identitystore.ListUsersOutput{Users: users, NextToken: next}, nil
}

type fakeListGroups struct{ pagedFake[idstoretypes.Group] }

func (f *fakeListGroups) ListGroups(_ context.Context, in *identitystore.ListGroupsInput, _ ...func(*identitystore.Options)) (*identitystore.ListGroupsOutput, error) {
	groups, next, err := f.page(in.NextToken)
	if err != nil {
		return nil, err
	}
	return &identitystore.ListGroupsOutput{Groups: groups, NextToken: next}, nil
}

type fakeListApplications struct {
	pagedFake[ssotypes.Application]
}

func (f *fakeListApplications) ListApplications(_ context.Context, in *ssoadmin.ListApplicationsInput, _ ...func(*ssoadmin.Options)) (*ssoadmin.ListApplicationsOutput, error) {
	apps, next, err := f.page(in.NextToken)
	if err != nil {
		return nil, err
	}
	return &ssoadmin.ListApplicationsOutput{Applications: apps, NextToken: next}, nil
}

// requireForbidden asserts err is a field-scoped Forbidden error naming exactly
// the permission.
func requireForbidden(t *testing.T, err error, permission string) {
	t.Helper()
	require.Error(t, err)
	require.ErrorIs(t, err, llx.ErrForbidden)
	var e *llx.Error
	require.True(t, errors.As(err, &e))
	assert.Equal(t, []string{permission}, e.Permissions)
	assert.Equal(t, llx.ErrorScope_ERROR_SCOPE_UNSPECIFIED, e.Scope, "a refused list must not stop the asset")
}

// requireStructuredErrorsOff guards the flag-off cases against a test that
// left structured errors on.
func requireStructuredErrorsOff(t *testing.T) {
	t.Helper()
	require.False(t, plugin.StructuredErrors(), "structured errors are off by default")
}

func identitycenterUser(id string) idstoretypes.User {
	return idstoretypes.User{UserId: aws.String(id), UserName: aws.String(id + "@example.com")}
}

func identitycenterGroup(id string) idstoretypes.Group {
	return idstoretypes.Group{GroupId: aws.String(id), DisplayName: aws.String("group " + id)}
}

func identitycenterApplication(arn string) ssotypes.Application {
	return ssotypes.Application{ApplicationArn: aws.String(arn), Name: aws.String(arn)}
}

// Synthetic: user ids and paging are invented; no target had a directory of
// more than one page.
func TestListIdentitycenterUsers(t *testing.T) {
	ctx := context.Background()
	twoPages := [][]idstoretypes.User{{identitycenterUser("u-1"), identitycenterUser("u-2")}, {identitycenterUser("u-3")}}

	t.Run("every page", func(t *testing.T) {
		f := &fakeListUsers{pagedFake[idstoretypes.User]{pages: twoPages, deniedPage: -1}}
		got, err := listIdentitycenterUsers(ctx, f, "d-0000000000")
		require.NoError(t, err)
		require.Len(t, got, 3)
		assert.Equal(t, "u-3", aws.ToString(got[2].UserId))
		assert.Equal(t, 2, f.calls)
	})

	t.Run("refused on the first page", func(t *testing.T) {
		enableStructuredErrors(t)
		f := &fakeListUsers{pagedFake[idstoretypes.User]{pages: twoPages, deniedPage: 0, err: identitycenterDenied("identitystore:ListUsers")}}
		got, err := listIdentitycenterUsers(ctx, f, "d-0000000000")
		requireForbidden(t, err, "identitystore:ListUsers")
		assert.Nil(t, got)
		assert.Equal(t, 1, f.calls, "a refusal is not retried")
	})

	t.Run("refused on a later page", func(t *testing.T) {
		enableStructuredErrors(t)
		f := &fakeListUsers{pagedFake[idstoretypes.User]{pages: twoPages, deniedPage: 1, err: identitycenterDenied("identitystore:ListUsers")}}
		got, err := listIdentitycenterUsers(ctx, f, "d-0000000000")
		requireForbidden(t, err, "identitystore:ListUsers")
		assert.Nil(t, got, "the pages before the refusal are not a complete answer")
	})

	t.Run("refused with structured errors off", func(t *testing.T) {
		requireStructuredErrorsOff(t)
		f := &fakeListUsers{pagedFake[idstoretypes.User]{pages: twoPages, deniedPage: 1, err: identitycenterDenied("identitystore:ListUsers")}}
		got, err := listIdentitycenterUsers(ctx, f, "d-0000000000")
		require.NoError(t, err)
		require.Len(t, got, 2, "keeps the pages read before the refusal")
	})

	t.Run("other errors pass through", func(t *testing.T) {
		enableStructuredErrors(t)
		boom := errors.New("dial tcp: connection refused")
		f := &fakeListUsers{pagedFake[idstoretypes.User]{pages: twoPages, deniedPage: 1, err: boom}}
		_, err := listIdentitycenterUsers(ctx, f, "d-0000000000")
		require.ErrorIs(t, err, boom)
		assert.NotErrorIs(t, err, llx.ErrForbidden)
	})
}

// Synthetic: group ids and paging are invented; no target had a directory of
// more than one page.
func TestListIdentitycenterGroups(t *testing.T) {
	ctx := context.Background()
	twoPages := [][]idstoretypes.Group{{identitycenterGroup("g-1")}, {identitycenterGroup("g-2")}}

	t.Run("every page", func(t *testing.T) {
		f := &fakeListGroups{pagedFake[idstoretypes.Group]{pages: twoPages, deniedPage: -1}}
		got, err := listIdentitycenterGroups(ctx, f, "d-0000000000")
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, "g-2", aws.ToString(got[1].GroupId))
	})

	t.Run("refused on the first page", func(t *testing.T) {
		enableStructuredErrors(t)
		f := &fakeListGroups{pagedFake[idstoretypes.Group]{pages: twoPages, deniedPage: 0, err: identitycenterDenied("identitystore:ListGroups")}}
		got, err := listIdentitycenterGroups(ctx, f, "d-0000000000")
		requireForbidden(t, err, "identitystore:ListGroups")
		assert.Nil(t, got)
		assert.Equal(t, 1, f.calls)
	})

	t.Run("refused on a later page", func(t *testing.T) {
		enableStructuredErrors(t)
		f := &fakeListGroups{pagedFake[idstoretypes.Group]{pages: twoPages, deniedPage: 1, err: identitycenterDenied("identitystore:ListGroups")}}
		got, err := listIdentitycenterGroups(ctx, f, "d-0000000000")
		requireForbidden(t, err, "identitystore:ListGroups")
		assert.Nil(t, got)
	})

	t.Run("refused with structured errors off", func(t *testing.T) {
		requireStructuredErrorsOff(t)
		f := &fakeListGroups{pagedFake[idstoretypes.Group]{pages: twoPages, deniedPage: 1, err: identitycenterDenied("identitystore:ListGroups")}}
		got, err := listIdentitycenterGroups(ctx, f, "d-0000000000")
		require.NoError(t, err)
		require.Len(t, got, 1)
	})
}

// Synthetic: application ARNs and paging are invented; no target had more
// than one page of applications.
func TestListIdentitycenterApplications(t *testing.T) {
	ctx := context.Background()
	instanceArn := "arn:aws:sso:::instance/ssoins-0000000000000000"
	twoPages := [][]ssotypes.Application{
		{identitycenterApplication("arn:aws:sso::000000000000:application/ssoins-0000000000000000/apl-1")},
		{identitycenterApplication("arn:aws:sso::000000000000:application/ssoins-0000000000000000/apl-2")},
	}

	t.Run("every page", func(t *testing.T) {
		f := &fakeListApplications{pagedFake[ssotypes.Application]{pages: twoPages, deniedPage: -1}}
		got, err := listIdentitycenterApplications(ctx, f, instanceArn)
		require.NoError(t, err)
		require.Len(t, got, 2)
	})

	t.Run("refused on the first page", func(t *testing.T) {
		enableStructuredErrors(t)
		f := &fakeListApplications{pagedFake[ssotypes.Application]{pages: twoPages, deniedPage: 0, err: identitycenterDenied("sso:ListApplications")}}
		got, err := listIdentitycenterApplications(ctx, f, instanceArn)
		requireForbidden(t, err, "sso:ListApplications")
		assert.Nil(t, got)
		assert.Equal(t, 1, f.calls)
	})

	t.Run("refused on a later page", func(t *testing.T) {
		enableStructuredErrors(t)
		f := &fakeListApplications{pagedFake[ssotypes.Application]{pages: twoPages, deniedPage: 1, err: identitycenterDenied("sso:ListApplications")}}
		got, err := listIdentitycenterApplications(ctx, f, instanceArn)
		requireForbidden(t, err, "sso:ListApplications")
		assert.Nil(t, got)
	})

	t.Run("refused with structured errors off", func(t *testing.T) {
		requireStructuredErrorsOff(t)
		f := &fakeListApplications{pagedFake[ssotypes.Application]{pages: twoPages, deniedPage: 1, err: identitycenterDenied("sso:ListApplications")}}
		got, err := listIdentitycenterApplications(ctx, f, instanceArn)
		require.NoError(t, err)
		require.Len(t, got, 1)
	})
}

// Synthetic: refusal and absence answers for ListInstances; no target showed
// a denied ListInstances.
func TestReadIdentitycenterInstances(t *testing.T) {
	ctx := context.Background()

	t.Run("refused", func(t *testing.T) {
		enableStructuredErrors(t)
		f := &fakeListInstances{errs: map[ssotypes.RegionScope]error{
			ssotypes.RegionScopeAllRegions: identitycenterDenied("sso:ListInstances"),
		}}
		got, err := readIdentitycenterInstances(ctx, f)
		requireForbidden(t, err, "sso:ListInstances")
		assert.Nil(t, got)
	})

	t.Run("refused with structured errors off", func(t *testing.T) {
		requireStructuredErrorsOff(t)
		f := &fakeListInstances{errs: map[ssotypes.RegionScope]error{
			ssotypes.RegionScopeAllRegions: identitycenterDenied("sso:ListInstances"),
		}}
		got, err := readIdentitycenterInstances(ctx, f)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("not available in the region is no instances", func(t *testing.T) {
		enableStructuredErrors(t)
		f := &fakeListInstances{errs: map[ssotypes.RegionScope]error{
			ssotypes.RegionScopeAllRegions: &smithy.GenericAPIError{Code: "UnknownOperationException"},
		}}
		got, err := readIdentitycenterInstances(ctx, f)
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}

// Synthetic: encryption configurations as DescribeInstance documents them.
func TestIdentitycenterCustomerKeyArn(t *testing.T) {
	assert.Empty(t, identitycenterCustomerKeyArn(nil))
	assert.Empty(t, identitycenterCustomerKeyArn(&ssotypes.EncryptionConfigurationDetails{
		KeyType:   ssotypes.KmsKeyTypeAwsOwnedKmsKey,
		KmsKeyArn: aws.String("arn:aws:kms:us-east-1:999999999999:key/aws-owned"),
	}), "an AWS owned key is not a key in the customer's account")
	assert.Equal(t, "arn:aws:kms:us-east-1:111111111111:key/abc", identitycenterCustomerKeyArn(&ssotypes.EncryptionConfigurationDetails{
		KeyType:   ssotypes.KmsKeyTypeCustomerManagedKey,
		KmsKeyArn: aws.String("arn:aws:kms:us-east-1:111111111111:key/abc"),
	}))
}
