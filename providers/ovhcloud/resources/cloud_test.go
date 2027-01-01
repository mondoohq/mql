// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/ovh/go-ovh/ovh"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const testProject = "5f1e0c0ffee04b7c9a1b2c3d4e5f6a7b"

// cloudRoutes answers the Public Cloud routes of one project.
// Synthetic: from https://eu.api.ovh.com/1.0/cloud.json (cloud.ProjectWithIAM,
// cloud.instance.Instance, cloud.user.User, cloud.storage.Container,
// cloud.network.Network, cloud.StorageContainerList, cloud.StorageContainer,
// cloud.kube.Cluster, cloud.kube.NodePool, cloud.kube.OpenIdConnect,
// cloud.project.database.Service) and
// https://eu.api.ovh.com/v2/publicCloud.json
// (publicCloud.securityGroup.SecurityGroup); no target showed this.
func cloudRoutes() map[string]apiRoute {
	p := "/cloud/project/" + testProject
	return map[string]apiRoute{
		"/cloud/project": ok(`["` + testProject + `"]`),
		p: ok(`{"project_id":"` + testProject + `","projectName":"prod","description":"Production",
			"status":"ok","access":"full","planCode":"project.2018","manualQuota":false,"unleash":true,
			"creationDate":"2022-01-01T00:00:00+01:00","expiration":null,
			"iam":{"id":"3b7d","urn":"urn:v1:eu:resource:publicCloudProject:` + testProject + `","displayName":"prod","tags":{"env":"prod"}}}`),
		p + "/region": ok(`["GRA11","SBG5","GRA"]`),
		p + "/instance": ok(`[
			{"id":"i-web","name":"web-1","region":"GRA11","availabilityZone":null,"status":"ACTIVE",
			 "flavorId":"f-b3-8","flavor":{"id":"f-b3-8","name":"b3-8"},"imageId":"img-1","image":{"id":"img-1","name":"Ubuntu 24.04"},
			 "sshKeyId":"key-1","planCode":"b3-8.consumption","monthlyBilling":null,
			 "ipAddresses":[{"ip":"51.0.0.10","type":"public","version":4,"networkId":"ext-net","gatewayIp":"51.0.0.1"},
			                {"ip":"10.0.0.5","type":"private","version":4,"networkId":"net-os-gra11","gatewayIp":null}],
			 "created":"2024-01-01T00:00:00+01:00"},
			{"id":"i-db","name":"db-1","region":"GRA11","status":"SHUTOFF","flavorId":"f-b3-16","flavor":null,"imageId":"img-1","image":null,
			 "sshKeyId":null,"monthlyBilling":{"since":"2024-01-01T00:00:00+01:00","status":"ok"},
			 "ipAddresses":[{"ip":"10.0.0.6","type":"private","version":4,"networkId":"net-os-gra11"}],
			 "created":"2024-01-02T00:00:00+01:00"}]`),
		p + "/user": ok(`[
			{"id":101,"username":"user-AbCd","description":"s3 writer","status":"ok","openstackId":"os-101",
			 "roles":[{"id":"r1","name":"objectstore_operator","description":"Object storage","permissions":["object_store"]}],
			 "creationDate":"2023-01-01T00:00:00+01:00"},
			{"id":102,"username":"user-EfGh","description":"admin","status":"ok","openstackId":"os-102",
			 "roles":[{"id":"r0","name":"administrator","description":"Admin","permissions":["all"]}],
			 "creationDate":"2023-01-01T00:00:00+01:00"}]`),
		p + "/storage": ok(`[
			{"id":"c1","name":"site","region":"GRA","containerType":"static","archive":false,"storedObjects":10,"storedBytes":2048},
			{"id":"c2","name":"backups","region":"GRA","containerType":"private","archive":true,"storedObjects":3,"storedBytes":99},
			{"id":"c3","name":"legacy","region":"SBG","containerType":null,"archive":null,"storedObjects":0,"storedBytes":0}]`),
		p + "/network/private": ok(`[{"id":"pn-123456_10","name":"backend","vlanId":10,"status":"ACTIVE","type":"private",
			"regions":[{"region":"GRA11","status":"ACTIVE","openstackId":"net-os-gra11"},{"region":"SBG5","status":"ACTIVE","openstackId":"net-os-sbg5"}]}]`),
	}
}

func newProject(t *testing.T, runtime *plugin.Runtime) *mqlOvhcloudCloudProject {
	t.Helper()
	projects := newRoot(t, runtime).GetCloudProjects()
	require.NoError(t, projects.Error)
	require.Len(t, projects.Data, 1)
	return projects.Data[0].(*mqlOvhcloudCloudProject)
}

func TestCloudProject(t *testing.T) {
	runtime, _ := newTestRuntime(t, cloudRoutes())
	p := newProject(t, runtime)
	assert.Equal(t, testProject, p.Id.Data)
	assert.Equal(t, "prod", p.Name.Data)
	assert.Equal(t, "full", p.Access.Data)
	assert.True(t, p.Unleash.Data)
	assert.Equal(t, "urn:v1:eu:resource:publicCloudProject:"+testProject, p.Urn.Data)
	assert.Equal(t, map[string]any{"env": "prod"}, p.Tags.Data)
	assert.Nil(t, p.ExpiresAt.Data)

	regions := p.GetRegions()
	require.NoError(t, regions.Error)
	assert.Equal(t, []any{"GRA11", "SBG5", "GRA"}, regions.Data)
}

func TestCloudProjectWithoutIAMBlock(t *testing.T) {
	// Synthetic: iam is nullable in cloud.ProjectWithIAM; no target showed this.
	runtime, _ := newTestRuntime(t, map[string]apiRoute{
		"/cloud/project":    ok(`["p1"]`),
		"/cloud/project/p1": ok(`{"project_id":"p1","status":"ok"}`),
	})
	p := newProject(t, runtime)
	// Without an IAM block nothing was read: null, not an empty string or map.
	assert.True(t, p.Urn.IsNull())
	assert.True(t, p.Tags.IsNull())
}

func TestCloudInstances(t *testing.T) {
	runtime, _ := newTestRuntime(t, cloudRoutes())
	instances := newProject(t, runtime).GetInstances()
	require.NoError(t, instances.Error)
	require.Len(t, instances.Data, 2)

	web := instances.Data[0].(*mqlOvhcloudCloudProjectInstance)
	assert.Equal(t, "b3-8", web.FlavorName.Data)
	assert.Equal(t, "Ubuntu 24.04", web.ImageName.Data)
	assert.False(t, web.MonthlyBillingEnabled.Data)
	require.Len(t, web.IpAddresses.Data, 2)
	assert.Equal(t, map[string]any{"ip": "51.0.0.10", "type": "public", "version": float64(4), "networkId": "ext-net", "gatewayIp": "51.0.0.1"}, web.IpAddresses.Data[0])
	pub := web.GetHasPublicIp()
	require.NoError(t, pub.Error)
	assert.True(t, pub.Data)

	db := instances.Data[1].(*mqlOvhcloudCloudProjectInstance)
	assert.Equal(t, "", db.FlavorName.Data)
	assert.True(t, db.MonthlyBillingEnabled.Data)
	pub = db.GetHasPublicIp()
	require.NoError(t, pub.Error)
	assert.False(t, pub.Data)
}

func TestCloudUsers(t *testing.T) {
	runtime, _ := newTestRuntime(t, cloudRoutes())
	users := newProject(t, runtime).GetUsers()
	require.NoError(t, users.Error)
	require.Len(t, users.Data, 2)
	admin := users.Data[1].(*mqlOvhcloudCloudProjectUser)
	assert.Equal(t, int64(102), admin.Id.Data)
	assert.Equal(t, []any{"administrator"}, admin.RoleNames.Data)
	assert.Equal(t, "os-102", admin.OpenstackId.Data)
}

// userRoutes adds the S3 credential and storage policy routes of the two
// users to cloudRoutes. Both users list the access key shared-access.
// Synthetic: from https://eu.api.ovh.com/1.0/cloud.json
// (cloud.user.S3Credentials, cloud.storage.PolicyRaw); no target showed this.
// The schema types the policy as a string and says nothing of its content, so
// the document here is only a marker.
func userRoutes() map[string]apiRoute {
	r := cloudRoutes()
	u := "/cloud/project/" + testProject + "/user"
	r[u+"/101/s3Credentials"] = ok(`[
		{"access":"example-access-1","tenantId":"tenant-a","userId":"os-101"},
		{"access":"","tenantId":"tenant-a","userId":"os-101"},
		{"access":"shared-access","tenantId":"tenant-a","userId":"os-101"}]`)
	r[u+"/102/s3Credentials"] = ok(`[{"access":"shared-access","tenantId":"tenant-b","userId":"os-102"}]`)
	r[u+"/101/policy"] = ok(`{"policy":"{\"Statement\":[]}"}`)
	return r
}

func testUsers(t *testing.T, routes map[string]apiRoute) (writer, admin *mqlOvhcloudCloudProjectUser, api *fakeAPI) {
	t.Helper()
	runtime, api := newTestRuntime(t, routes)
	users := newProject(t, runtime).GetUsers()
	require.NoError(t, users.Error)
	require.Len(t, users.Data, 2)
	return users.Data[0].(*mqlOvhcloudCloudProjectUser), users.Data[1].(*mqlOvhcloudCloudProjectUser), api
}

func TestCloudUserS3Credentials(t *testing.T) {
	writer, admin, api := testUsers(t, userRoutes())

	creds := writer.GetS3Credentials()
	require.NoError(t, creds.Error)
	// The record without an access key is left out.
	require.Len(t, creds.Data, 2)
	first := creds.Data[0].(*mqlOvhcloudCloudProjectUserS3Credential)
	assert.Equal(t, "example-access-1", first.Id.Data)
	second := creds.Data[1].(*mqlOvhcloudCloudProjectUserS3Credential)
	assert.Equal(t, "shared-access", second.Id.Data)

	// The same access key under another user is another credential, not the
	// cached one of the first user.
	other := admin.GetS3Credentials()
	require.NoError(t, other.Error)
	require.Len(t, other.Data, 1)
	shared := other.Data[0].(*mqlOvhcloudCloudProjectUserS3Credential)
	assert.Equal(t, "shared-access", shared.Id.Data)
	assert.NotEqual(t, second.MqlID(), shared.MqlID())

	assert.Equal(t, 1, api.hitCount("/cloud/project/"+testProject+"/user/101/s3Credentials"))
}

// Synthetic: answers of the credential list other than a list with entries
// (the error model of cloud.json); no target showed this.
func TestCloudUserS3CredentialsAbsentAndRefused(t *testing.T) {
	path := "/cloud/project/" + testProject + "/user/101/s3Credentials"

	t.Run("a user without credentials", func(t *testing.T) {
		routes := userRoutes()
		routes[path] = ok(`[]`)
		writer, _, _ := testUsers(t, routes)
		creds := writer.GetS3Credentials()
		require.NoError(t, creds.Error)
		assert.Empty(t, creds.Data)
	})

	t.Run("a user deleted since the list", func(t *testing.T) {
		routes := userRoutes()
		delete(routes, path)
		writer, _, _ := testUsers(t, routes)
		creds := writer.GetS3Credentials()
		require.NoError(t, creds.Error)
		assert.Empty(t, creds.Data)
	})

	t.Run("a refusal is an error, not an empty list", func(t *testing.T) {
		routes := userRoutes()
		routes[path] = status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)
		writer, _, _ := testUsers(t, routes)
		creds := writer.GetS3Credentials()
		require.ErrorIs(t, creds.Error, llx.ErrForbidden)
		assert.Equal(t, []string{"publicCloudProject:apiovh:user/s3Credentials/get"}, permissionsOf(t, creds.Error))
	})

	t.Run("an expired session is an error", func(t *testing.T) {
		routes := userRoutes()
		routes[path] = status(401, `{"class":"Client::Unauthorized","message":"expired"}`)
		writer, _, _ := testUsers(t, routes)
		assert.ErrorIs(t, writer.GetS3Credentials().Error, llx.ErrUnauthenticated)
	})
}

func TestS3CredentialID(t *testing.T) {
	// Synthetic: the key of a credential names its project and user; no
	// target showed this.
	a := s3CredentialID("p1", 101, "shared-access")
	assert.Equal(t, "cloudUser/p1/101/s3Credential/shared-access", a)
	assert.NotEqual(t, a, s3CredentialID("p1", 102, "shared-access"))
	assert.NotEqual(t, a, s3CredentialID("p2", 101, "shared-access"))
}

func TestCloudUserStoragePolicy(t *testing.T) {
	writer, admin, api := testUsers(t, userRoutes())

	policy := writer.GetStoragePolicy()
	require.NoError(t, policy.Error)
	assert.Equal(t, `{"Statement":[]}`, policy.Data)
	assert.False(t, writer.StoragePolicy.IsNull())

	// Synthetic: the route of user 102 answers 404; a user without a policy
	// reads as null, not as an empty string.
	none := admin.GetStoragePolicy()
	require.NoError(t, none.Error)
	assert.True(t, admin.StoragePolicy.IsNull())
	assert.Equal(t, 1, api.hitCount("/cloud/project/"+testProject+"/user/102/policy"))
}

// Synthetic: policy records without a document and failed reads
// (cloud.storage.PolicyRaw and the error model of cloud.json); no target
// showed this.
func TestCloudUserStoragePolicyAbsentAndRefused(t *testing.T) {
	path := "/cloud/project/" + testProject + "/user/101/policy"
	for name, body := range map[string]string{
		"empty policy":      `{"policy":""}`,
		"whitespace policy": `{"policy":"  \n"}`,
		"null policy":       `{"policy":null}`,
		"no policy key":     `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			routes := userRoutes()
			routes[path] = ok(body)
			writer, _, _ := testUsers(t, routes)
			require.NoError(t, writer.GetStoragePolicy().Error)
			assert.True(t, writer.StoragePolicy.IsNull())
		})
	}

	t.Run("a refusal is an error, not null", func(t *testing.T) {
		routes := userRoutes()
		routes[path] = status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)
		writer, _, _ := testUsers(t, routes)
		policy := writer.GetStoragePolicy()
		require.ErrorIs(t, policy.Error, llx.ErrForbidden)
		assert.Equal(t, []string{"publicCloudProject:apiovh:user/policy/get"}, permissionsOf(t, policy.Error))
	})
}

func TestSwiftContainers(t *testing.T) {
	runtime, _ := newTestRuntime(t, cloudRoutes())
	containers := newProject(t, runtime).GetSwiftContainers()
	require.NoError(t, containers.Error)
	require.Len(t, containers.Data, 3)

	want := map[string]bool{"site": true, "backups": false, "legacy": false}
	for _, x := range containers.Data {
		c := x.(*mqlOvhcloudCloudProjectSwiftContainer)
		pub := c.GetIsPublic()
		require.NoError(t, pub.Error)
		assert.Equal(t, want[c.Name.Data], pub.Data, c.Name.Data)
	}
	assert.True(t, containers.Data[1].(*mqlOvhcloudCloudProjectSwiftContainer).Archive.Data)
}

func TestIsPublicSwiftContainer(t *testing.T) {
	// Synthetic: cloud.storage.TypeEnum values; no target showed this.
	assert.True(t, isPublicSwiftContainer("public"))
	assert.True(t, isPublicSwiftContainer("static"))
	assert.False(t, isPublicSwiftContainer("private"))
	assert.False(t, isPublicSwiftContainer(""))
}

func TestPrivateNetworkLookupByOpenstackID(t *testing.T) {
	runtime, _ := newTestRuntime(t, cloudRoutes())
	p := newProject(t, runtime)

	nets := p.GetPrivateNetworks()
	require.NoError(t, nets.Error)
	require.Len(t, nets.Data, 1)
	n := nets.Data[0].(*mqlOvhcloudCloudProjectPrivateNetwork)
	assert.Equal(t, int64(10), n.VlanId.Data)

	for _, id := range []string{"pn-123456_10", "net-os-gra11", "net-os-sbg5"} {
		got, err := privateNetworkByID(runtime, testProject, id)
		require.NoError(t, err)
		require.NotNil(t, got, id)
		assert.Same(t, n, got)
	}
	got, err := privateNetworkByID(runtime, testProject, "net-unknown")
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestPrivateNetworkSubnets(t *testing.T) {
	// Synthetic: from the cloud.json API schema (cloud.network.Subnet,
	// cloud.network.IPPool); no target showed this. The second subnet has no
	// gateway and DHCP off.
	routes := cloudRoutes()
	path := "/cloud/project/" + testProject + "/network/private/pn-123456_10/subnet"
	routes[path] = ok(`[
		{"id":"sub-gra","cidr":"10.0.0.0/24","dhcpEnabled":true,"gatewayIp":"10.0.0.1",
		 "ipPools":[{"dhcp":true,"start":"10.0.0.10","end":"10.0.0.200","network":"10.0.0.0/24","region":"GRA11"}]},
		{"id":"sub-sbg","cidr":"10.0.1.0/24","dhcpEnabled":false,"gatewayIp":null,"ipPools":[]}]`)
	runtime, api := newTestRuntime(t, routes)
	nets := newProject(t, runtime).GetPrivateNetworks()
	require.NoError(t, nets.Error)
	subnets := nets.Data[0].(*mqlOvhcloudCloudProjectPrivateNetwork).GetSubnets()
	require.NoError(t, subnets.Error)
	require.Len(t, subnets.Data, 2)

	gra := subnets.Data[0].(*mqlOvhcloudCloudProjectPrivateNetworkSubnet)
	assert.Equal(t, "sub-gra", gra.Id.Data)
	assert.Equal(t, "10.0.0.0/24", gra.Cidr.Data)
	assert.True(t, gra.DhcpEnabled.Data)
	assert.Equal(t, "10.0.0.1", gra.GatewayIp.Data)
	assert.Equal(t, []any{map[string]any{
		"region": "GRA11", "network": "10.0.0.0/24", "start": "10.0.0.10", "end": "10.0.0.200", "dhcp": true,
	}}, gra.IpPools.Data)

	sbg := subnets.Data[1].(*mqlOvhcloudCloudProjectPrivateNetworkSubnet)
	assert.Equal(t, "10.0.1.0/24", sbg.Cidr.Data)
	assert.False(t, sbg.DhcpEnabled.Data)
	assert.True(t, sbg.GatewayIp.IsNull(), "a subnet without a gateway reads null, not an empty address")
	assert.Empty(t, sbg.IpPools.Data)
	assert.Equal(t, 1, api.hitCount(path))
}

func TestPrivateNetworkSubnetsRefused(t *testing.T) {
	// Synthetic: a 403 without IAM details; no target showed this. A refusal
	// is an error naming the action, never an empty subnet list.
	routes := cloudRoutes()
	routes["/cloud/project/"+testProject+"/network/private/pn-123456_10/subnet"] = status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)
	runtime, _ := newTestRuntime(t, routes)
	nets := newProject(t, runtime).GetPrivateNetworks()
	require.NoError(t, nets.Error)
	subnets := nets.Data[0].(*mqlOvhcloudCloudProjectPrivateNetwork).GetSubnets()
	require.ErrorIs(t, subnets.Error, llx.ErrForbidden)
	var lerr *llx.Error
	require.True(t, errors.As(subnets.Error, &lerr))
	assert.Equal(t, []string{"publicCloudProject:apiovh:network/private/subnet/get"}, lerr.Permissions)
}

func TestSkippedPartitionLevel(t *testing.T) {
	// Synthetic: go-ovh APIError codes; no target showed this. A region
	// without the service answers 400 or 404 and is expected; anything else
	// leaves data out and is a warning.
	assert.Equal(t, zerolog.DebugLevel, skippedPartitionLevel(&ovh.APIError{Code: 400}))
	assert.Equal(t, zerolog.DebugLevel, skippedPartitionLevel(&ovh.APIError{Code: 404}))
	assert.Equal(t, zerolog.WarnLevel, skippedPartitionLevel(&ovh.APIError{Code: 403}))
	assert.Equal(t, zerolog.WarnLevel, skippedPartitionLevel(&ovh.APIError{Code: 503}))
	assert.Equal(t, zerolog.WarnLevel, skippedPartitionLevel(errors.New("connection reset")))
}
