// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vmware/govmomi/crypto"
	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/task"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"
	"go.mondoo.com/mql/llx"
)

// Synthetic (vcsim): two KMIP clusters registered through the vSphere API
// and their status read back with the call the provider makes. The simulator
// reports names and a green status, but no certificates and no trust flags,
// so those read as null.
func TestKmipStatus_Simulator(t *testing.T) {
	simulator.Test(func(ctx context.Context, c *vim25.Client) {
		mgr, err := crypto.GetManagerKmip(c)
		require.NoError(t, err)
		for _, s := range []types.KmipServerSpec{
			{ClusterId: types.KeyProviderId{Id: "kms-a"}, Info: types.KmipServerInfo{Name: "kms-a-1", Address: "192.0.2.11", Port: 5696}},
			{ClusterId: types.KeyProviderId{Id: "kms-a"}, Info: types.KmipServerInfo{Name: "kms-a-2", Address: "192.0.2.12", Port: 5696}},
			{ClusterId: types.KeyProviderId{Id: "kms-b"}, Info: types.KmipServerInfo{Name: "kms-b-1", Address: "192.0.2.21", Port: 5696}},
		} {
			require.NoError(t, mgr.RegisterKmipServer(ctx, s))
		}

		clusters, err := mgr.ListKmipServers(ctx, nil)
		require.NoError(t, err)
		kmsA := findKmipClusterInfo(clusters, "kms-a")
		require.NotNil(t, kmsA)
		require.Len(t, kmsA.Servers, 2)
		assert.Nil(t, findKmipClusterInfo(clusters, "kms-c"))

		statuses, err := mgr.GetStatus(ctx, *kmsA)
		require.NoError(t, err)

		status := findKmipClusterStatus(statuses, "kms-a")
		require.NotNil(t, status)
		assert.Equal(t, types.ManagedEntityStatusGreen, status.OverallStatus)
		assert.Nil(t, certNotAfter(status.ClientCertInfo))
		assert.Nil(t, findKmipClusterStatus(statuses, "kms-b"))

		server := findKmipServerStatus(status, "kms-a-2")
		require.NotNil(t, server)
		assert.Equal(t, "kms-a-2", server.Name)
		assert.Equal(t, types.ManagedEntityStatusGreen, server.Status)
		assert.Nil(t, server.ClientTrustServer)
		assert.Nil(t, server.ServerTrustClient)
		assert.Nil(t, certNotAfter(server.CertInfo))
		assert.Nil(t, findKmipServerStatus(status, "kms-b-1"))
	})
}

// Synthetic: cluster statuses built by hand in the shape vCenter documents;
// no vCenter with a key server was available.
func TestFindKmipStatus(t *testing.T) {
	notAfter := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	statuses := []types.CryptoManagerKmipClusterStatus{
		{ClusterId: types.KeyProviderId{Id: "kms-a"}, OverallStatus: types.ManagedEntityStatusGreen},
		{
			ClusterId:      types.KeyProviderId{Id: "kms-b"},
			OverallStatus:  types.ManagedEntityStatusRed,
			ClientCertInfo: &types.CryptoManagerKmipCertificateInfo{NotAfter: notAfter},
			Servers: []types.CryptoManagerKmipServerStatus{
				{Name: "b-1", Status: types.ManagedEntityStatusGreen, ClientTrustServer: types.NewBool(true), ServerTrustClient: types.NewBool(true)},
				{Name: "b-2", Status: types.ManagedEntityStatusRed, ConnectionStatus: "Cannot establish trust connection.", ClientTrustServer: types.NewBool(false)},
			},
		},
	}

	b := findKmipClusterStatus(statuses, "kms-b")
	require.NotNil(t, b)
	assert.Equal(t, types.ManagedEntityStatusRed, b.OverallStatus)
	got := certNotAfter(b.ClientCertInfo)
	require.NotNil(t, got)
	assert.Equal(t, notAfter, *got)

	assert.Nil(t, findKmipClusterStatus(statuses, "kms-c"))
	assert.Nil(t, findKmipClusterStatus(nil, "kms-a"))

	b2 := findKmipServerStatus(b, "b-2")
	require.NotNil(t, b2)
	assert.Equal(t, "Cannot establish trust connection.", b2.ConnectionStatus)
	require.NotNil(t, b2.ClientTrustServer)
	assert.False(t, *b2.ClientTrustServer)
	assert.Nil(t, b2.ServerTrustClient)

	assert.Nil(t, findKmipServerStatus(b, "a-1"))
	assert.Nil(t, findKmipServerStatus(nil, "b-1"))
}

// Synthetic: key server resource IDs, including a cluster ID that itself
// contains a slash; no target showed one.
func TestKmsServerClusterId(t *testing.T) {
	for _, tc := range []struct{ clusterId, name string }{
		{"kms-a", "kms-a-1"},
		{"dc/kms", "server/1"},
	} {
		got, ok := kmsServerClusterId(kmsServerId(tc.clusterId, tc.name), tc.name)
		require.True(t, ok)
		assert.Equal(t, tc.clusterId, got)
	}
	_, ok := kmsServerClusterId("kms-a/other", "kms-a-1")
	assert.False(t, ok)
}

// Synthetic: a certificate entry with no expiry; no target showed this.
func TestCertNotAfter(t *testing.T) {
	assert.Nil(t, certNotAfter(nil))
	assert.Nil(t, certNotAfter(&types.CryptoManagerKmipCertificateInfo{}))
}

// Synthetic: faults built by hand in the shapes govmomi returns them (a SOAP
// fault from a method call, a task fault from a finished task).
func TestClassifyVimError(t *testing.T) {
	assert.NoError(t, classifyVimError(nil))

	plain := errors.New("connection reset by peer")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(classifyVimError(plain)))

	noPerm := soap.WrapVimFault(&types.NoPermission{PrivilegeId: "Cryptographer.ManageKeyServers"})
	assert.True(t, errors.Is(classifyVimError(noPerm), llx.ErrForbidden))
	assert.True(t, errors.Is(classifyVimError(fmt.Errorf("status: %w", noPerm)), llx.ErrForbidden))

	taskFault := task.Error{LocalizedMethodFault: &types.LocalizedMethodFault{Fault: &types.NoPermission{}}}
	assert.True(t, errors.Is(classifyVimError(taskFault), llx.ErrForbidden))

	notAuth := soap.WrapVimFault(&types.NotAuthenticated{})
	assert.True(t, errors.Is(classifyVimError(notAuth), llx.ErrUnauthenticated))

	other := soap.WrapVimFault(&types.InvalidArgument{})
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(classifyVimError(other)))
}
