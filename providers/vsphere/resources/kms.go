// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/vmware/govmomi/crypto"
	"github.com/vmware/govmomi/fault"
	vimtypes "github.com/vmware/govmomi/vim25/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/vsphere/connection"
)

// classifyVimError turns a vSphere refusal into a classified error: a
// NotAuthenticated fault is Unauthenticated, a NoPermission fault is
// Forbidden. Anything else is returned unchanged.
func classifyVimError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case fault.Is(err, &vimtypes.NotAuthenticated{}):
		return llx.Unauthenticated(err)
	case fault.Is(err, &vimtypes.NoPermission{}):
		return llx.Forbidden(err)
	}
	return err
}

type mqlVsphereKmsClusterInternal struct {
	// info is the cluster as ListKmipServers returned it, passed back to
	// RetrieveKmipServersStatus so vCenter checks exactly these servers.
	info vimtypes.KmipClusterInfo

	infoLock sync.Mutex

	statusLock sync.Mutex
	statusDone bool
	status     *vimtypes.CryptoManagerKmipClusterStatus
	statusErr  error
}

func kmipManager(runtime *plugin.Runtime) (*crypto.ManagerKmip, error) {
	conn := runtime.Connection.(*connection.VsphereConnection)
	mgr, err := crypto.GetManagerKmip(conn.Client().Client)
	if err != nil {
		return nil, classifyVimError(err)
	}
	return mgr, nil
}

// clusterInfo returns the cluster as ListKmipServers reported it. The
// vsphere.kmsClusters lister attaches it; a resource that arrives without it
// (restored from the resource cache or a recording) lists the clusters again.
func (c *mqlVsphereKmsCluster) clusterInfo() (vimtypes.KmipClusterInfo, error) {
	c.infoLock.Lock()
	defer c.infoLock.Unlock()
	if c.info.ClusterId.Id != "" {
		return c.info, nil
	}
	mgr, err := kmipManager(c.MqlRuntime)
	if err != nil {
		return vimtypes.KmipClusterInfo{}, err
	}
	clusters, err := mgr.ListKmipServers(context.Background(), nil)
	if err != nil {
		return vimtypes.KmipClusterInfo{}, classifyVimError(err)
	}
	if found := findKmipClusterInfo(clusters, c.ClusterId.Data); found != nil {
		c.info = *found
		return c.info, nil
	}
	// The cluster is gone from vCenter: ask for its status by ID alone, which
	// returns no status and reads as null.
	return vimtypes.KmipClusterInfo{ClusterId: vimtypes.KeyProviderId{Id: c.ClusterId.Data}}, nil
}

// findKmipClusterInfo picks the cluster with the given ID.
func findKmipClusterInfo(clusters []vimtypes.KmipClusterInfo, clusterId string) *vimtypes.KmipClusterInfo {
	for i := range clusters {
		if clusters[i].ClusterId.Id == clusterId {
			return &clusters[i]
		}
	}
	return nil
}

// clusterStatus asks vCenter for the cluster's status once and caches the
// answer. vCenter contacts every key server of the cluster to answer, so the
// call is made only when a status field is queried. A nil status with a nil
// error means vCenter returned no status for this cluster.
func (c *mqlVsphereKmsCluster) clusterStatus() (*vimtypes.CryptoManagerKmipClusterStatus, error) {
	c.statusLock.Lock()
	defer c.statusLock.Unlock()
	if c.statusDone {
		return c.status, c.statusErr
	}

	info, err := c.clusterInfo()
	if err != nil {
		return nil, err
	}
	mgr, err := kmipManager(c.MqlRuntime)
	if err != nil {
		return nil, err
	}
	statuses, err := mgr.GetStatus(context.Background(), info)
	c.status = findKmipClusterStatus(statuses, info.ClusterId.Id)
	c.statusErr = classifyVimError(err)
	c.statusDone = true
	return c.status, c.statusErr
}

// findKmipClusterStatus picks the status of the cluster with the given ID.
func findKmipClusterStatus(statuses []vimtypes.CryptoManagerKmipClusterStatus, clusterId string) *vimtypes.CryptoManagerKmipClusterStatus {
	for i := range statuses {
		if statuses[i].ClusterId.Id == clusterId {
			return &statuses[i]
		}
	}
	return nil
}

// findKmipServerStatus picks the status of the named server from a cluster
// status; nil when the cluster status is nil or does not list the server.
func findKmipServerStatus(status *vimtypes.CryptoManagerKmipClusterStatus, name string) *vimtypes.CryptoManagerKmipServerStatus {
	if status == nil {
		return nil
	}
	for i := range status.Servers {
		if status.Servers[i].Name == name {
			return &status.Servers[i]
		}
	}
	return nil
}

// certNotAfter returns the expiry of a KMIP certificate; nil when vCenter
// reported no certificate or no expiry.
func certNotAfter(info *vimtypes.CryptoManagerKmipCertificateInfo) *time.Time {
	if info == nil || info.NotAfter.IsZero() {
		return nil
	}
	t := info.NotAfter
	return &t
}

func (c *mqlVsphereKmsCluster) overallStatus() (string, error) {
	status, err := c.clusterStatus()
	if err != nil {
		return "", err
	}
	if status == nil || status.OverallStatus == "" {
		c.OverallStatus.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(status.OverallStatus), nil
}

func (c *mqlVsphereKmsCluster) clientCertificateNotAfter() (*time.Time, error) {
	status, err := c.clusterStatus()
	if err != nil {
		return nil, err
	}
	var info *vimtypes.CryptoManagerKmipCertificateInfo
	if status != nil {
		info = status.ClientCertInfo
	}
	t := certNotAfter(info)
	if t == nil {
		c.ClientCertificateNotAfter.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

// kmsServers builds the cluster's vsphere.kmsCluster.server resources from
// the servers ListKmipServers returned.
func (c *mqlVsphereKmsCluster) kmsServers() ([]any, error) {
	info, err := c.clusterInfo()
	if err != nil {
		return nil, err
	}
	return newKmsServerResources(c.MqlRuntime, c, info)
}

// kmsServerId is the resource ID of a key server: its cluster ID and name.
func kmsServerId(clusterId, name string) string {
	return clusterId + "/" + name
}

// kmsServerClusterId recovers the cluster ID from a key server's resource ID.
func kmsServerClusterId(id, name string) (string, bool) {
	return strings.CutSuffix(id, "/"+name)
}

func newKmsServerResources(runtime *plugin.Runtime, cluster *mqlVsphereKmsCluster, info vimtypes.KmipClusterInfo) ([]any, error) {
	res := make([]any, 0, len(info.Servers))
	for _, s := range info.Servers {
		r, err := CreateResource(runtime, "vsphere.kmsCluster.server", map[string]*llx.RawData{
			"__id":    llx.StringData(kmsServerId(info.ClusterId.Id, s.Name)),
			"name":    llx.StringData(s.Name),
			"address": llx.StringData(s.Address),
			"port":    llx.IntData(int64(s.Port)),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlVsphereKmsClusterServer).cluster = cluster
		res = append(res, r)
	}
	return res, nil
}

type mqlVsphereKmsClusterServerInternal struct {
	cluster     *mqlVsphereKmsCluster
	clusterLock sync.Mutex
}

// parentCluster returns the cluster this server belongs to. kmsServers
// attaches it; a server that arrives without it (restored from the resource
// cache or a recording) finds it among vsphere.kmsClusters by the cluster ID
// in its resource ID. Nil when the cluster is no longer registered.
func (s *mqlVsphereKmsClusterServer) parentCluster() (*mqlVsphereKmsCluster, error) {
	s.clusterLock.Lock()
	defer s.clusterLock.Unlock()
	if s.cluster != nil {
		return s.cluster, nil
	}
	clusterId, ok := kmsServerClusterId(s.MqlID(), s.Name.Data)
	if !ok {
		return nil, nil
	}
	obj, err := CreateResource(s.MqlRuntime, "vsphere", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	clusters := obj.(*mqlVsphere).GetKmsClusters()
	if clusters.Error != nil {
		return nil, clusters.Error
	}
	for _, c := range clusters.Data {
		if cluster := c.(*mqlVsphereKmsCluster); cluster.ClusterId.Data == clusterId {
			s.cluster = cluster
			return cluster, nil
		}
	}
	return nil, nil
}

// serverStatus returns this server's entry in the cluster status; nil when
// vCenter reported none for it.
func (s *mqlVsphereKmsClusterServer) serverStatus() (*vimtypes.CryptoManagerKmipServerStatus, error) {
	cluster, err := s.parentCluster()
	if err != nil || cluster == nil {
		return nil, err
	}
	status, err := cluster.clusterStatus()
	if err != nil {
		return nil, err
	}
	return findKmipServerStatus(status, s.Name.Data), nil
}

func (s *mqlVsphereKmsClusterServer) status() (string, error) {
	st, err := s.serverStatus()
	if err != nil {
		return "", err
	}
	if st == nil || st.Status == "" {
		s.Status.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(st.Status), nil
}

func (s *mqlVsphereKmsClusterServer) connectionStatus() (string, error) {
	st, err := s.serverStatus()
	if err != nil {
		return "", err
	}
	if st == nil {
		s.ConnectionStatus.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return st.ConnectionStatus, nil
}

func (s *mqlVsphereKmsClusterServer) certificateNotAfter() (*time.Time, error) {
	st, err := s.serverStatus()
	if err != nil {
		return nil, err
	}
	var info *vimtypes.CryptoManagerKmipCertificateInfo
	if st != nil {
		info = st.CertInfo
	}
	t := certNotAfter(info)
	if t == nil {
		s.CertificateNotAfter.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

func (s *mqlVsphereKmsClusterServer) clientTrustsServer() (bool, error) {
	st, err := s.serverStatus()
	if err != nil {
		return false, err
	}
	if st == nil || st.ClientTrustServer == nil {
		s.ClientTrustsServer.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *st.ClientTrustServer, nil
}

func (s *mqlVsphereKmsClusterServer) serverTrustsClient() (bool, error) {
	st, err := s.serverStatus()
	if err != nil {
		return false, err
	}
	if st == nil || st.ServerTrustClient == nil {
		s.ServerTrustsClient.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *st.ServerTrustClient, nil
}
