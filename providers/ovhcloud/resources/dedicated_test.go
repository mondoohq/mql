// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// dedicatedRoutes answers two servers: one booting into rescue mode, one
// without a boot id.
// Synthetic: from https://eu.api.ovh.com/1.0/dedicated/server.json
// (dedicated.server.DedicatedWithIAM, dedicated.server.Netboot); no target
// showed this.
func dedicatedRoutes() map[string]apiRoute {
	return map[string]apiRoute{
		"/dedicated/server": ok(`["ns1.ip-1-2-3.eu","ns2.ip-1-2-4.eu"]`),
		"/dedicated/server/ns1.ip-1-2-3.eu": ok(`{"name":"ns1.ip-1-2-3.eu","serverId":12345,"ip":"192.0.2.10",
			"reverse":"ns1.ip-1-2-3.eu","os":"debian12_64","state":"ok","powerState":"poweron","monitoring":false,
			"noIntervention":false,"professionalUse":false,"supportLevel":"pro","datacenter":"gra3","region":"eu-west-gra",
			"availabilityZone":"eu-west-gra-a","commercialRange":"advance","rack":"G123","linkSpeed":1000,
			"rescueMail":null,"rescueSshKey":"ssh-ed25519 AAAA rescue","bootId":1122,"bootScript":null,
			"iam":{"id":"s1","urn":"urn:v1:eu:resource:dedicatedServer:ns1.ip-1-2-3.eu","displayName":"web-bm-1","tags":{"env":"prod"}}}`),
		"/dedicated/server/ns1.ip-1-2-3.eu/boot/1122": ok(`{"bootId":1122,"bootType":"rescue","description":"Rescue","kernel":"rescue64-pro"}`),
		"/dedicated/server/ns2.ip-1-2-4.eu": ok(`{"name":"ns2.ip-1-2-4.eu","serverId":12346,"ip":"192.0.2.11",
			"reverse":null,"os":"none_64","state":"hacked","powerState":"poweroff","monitoring":true,"bootId":null,"linkSpeed":null}`),
	}
}

func TestDedicatedServers(t *testing.T) {
	runtime, _ := newTestRuntime(t, dedicatedRoutes())
	servers := newRoot(t, runtime).GetDedicatedServers()
	require.NoError(t, servers.Error)
	require.Len(t, servers.Data, 2)

	s1 := servers.Data[0].(*mqlOvhcloudDedicatedServer)
	assert.Equal(t, "web-bm-1", s1.DisplayName.Data)
	assert.Equal(t, int64(12345), s1.ServerId.Data)
	assert.Equal(t, "debian12_64", s1.Os.Data)
	assert.False(t, s1.MonitoringEnabled.Data)
	assert.Equal(t, int64(1000), s1.LinkSpeed.Data)
	boot := s1.GetBootType()
	require.NoError(t, boot.Error)
	assert.Equal(t, "rescue", boot.Data)
	rescue := s1.GetIsInRescueMode()
	require.NoError(t, rescue.Error)
	assert.True(t, rescue.Data)

	s2 := servers.Data[1].(*mqlOvhcloudDedicatedServer)
	assert.Equal(t, "hacked", s2.State.Data)
	assert.True(t, s2.LinkSpeed.IsNull())
	boot = s2.GetBootType()
	require.NoError(t, boot.Error)
	assert.True(t, s2.BootType.IsNull())
}

func TestDedicatedServerIPsAndInterfaces(t *testing.T) {
	// Synthetic: from https://eu.api.ovh.com/1.0/dedicated/server.json
	// (ipBlock[], dedicated.networkInterfaceController.NetworkInterfaceController);
	// no target showed this.
	routes := dedicatedRoutes()
	s := "/dedicated/server/ns1.ip-1-2-3.eu"
	routes[s+"/ips"] = ok(`["192.0.2.10/32","2001:db8:1::/64"]`)
	// The third controller was removed between the list and the detail read
	// and answers 404.
	routes[s+"/networkInterfaceController"] = ok(`["aa:bb:cc:00:00:01","aa:bb:cc:00:00:02","aa:bb:cc:00:00:03"]`)
	routes[s+"/networkInterfaceController/aa:bb:cc:00:00:01"] = ok(`{"mac":"aa:bb:cc:00:00:01","linkType":"public","virtualNetworkInterface":null}`)
	routes[s+"/networkInterfaceController/aa:bb:cc:00:00:02"] = ok(`{"mac":"aa:bb:cc:00:00:02","linkType":"private","virtualNetworkInterface":"5b1c0e2a-0000-4000-8000-000000000002"}`)
	runtime, _ := newTestRuntime(t, routes)
	servers := newRoot(t, runtime).GetDedicatedServers()
	require.NoError(t, servers.Error)
	srv := servers.Data[0].(*mqlOvhcloudDedicatedServer)

	ips := srv.GetIps()
	require.NoError(t, ips.Error)
	assert.Equal(t, []any{"192.0.2.10/32", "2001:db8:1::/64"}, ips.Data)

	ifaces := srv.GetNetworkInterfaces()
	require.NoError(t, ifaces.Error)
	require.Len(t, ifaces.Data, 2)
	assert.Equal(t, map[string]any{"mac": "aa:bb:cc:00:00:01", "linkType": "public", "virtualNetworkInterface": nil}, ifaces.Data[0])
	assert.Equal(t, "private", ifaces.Data[1].(map[string]any)["linkType"])
}

func permissionsOf(t *testing.T, err error) []string {
	t.Helper()
	var lerr *llx.Error
	require.True(t, errors.As(err, &lerr))
	return lerr.Permissions
}

func listDedicatedServers(t *testing.T, routes map[string]apiRoute) (*mqlOvhcloudDedicatedServer, *mqlOvhcloudDedicatedServer, *fakeAPI) {
	t.Helper()
	runtime, api := newTestRuntime(t, routes)
	servers := newRoot(t, runtime).GetDedicatedServers()
	require.NoError(t, servers.Error)
	require.Len(t, servers.Data, 2)
	return servers.Data[0].(*mqlOvhcloudDedicatedServer), servers.Data[1].(*mqlOvhcloudDedicatedServer), api
}

const (
	testServer1 = "/dedicated/server/ns1.ip-1-2-3.eu"
	testServer2 = "/dedicated/server/ns2.ip-1-2-4.eu"
)

func TestDedicatedServerRescueKeyAndRootDevice(t *testing.T) {
	// Synthetic: rescueSshKey and rootDevice are nullable strings of
	// dedicated.server.DedicatedWithIAM in the baremetal API schema; no
	// target showed this. The key text and the device name are illustrative.
	routes := dedicatedRoutes()
	s1, s2, _ := listDedicatedServers(t, routes)
	assert.True(t, s1.RescueSshKeyConfigured.Data)
	assert.Equal(t, "ssh-ed25519 AAAA rescue", s1.RescueSshKey.Data)
	assert.True(t, s1.RootDevice.IsNull())

	// Synthetic: a record without the two properties. No key is false, a
	// measured answer, and the key itself is null rather than empty.
	assert.False(t, s2.RescueSshKeyConfigured.Data)
	assert.False(t, s2.RescueSshKeyConfigured.IsNull())
	assert.True(t, s2.RescueSshKey.IsNull())

	// Synthetic: a key of whitespace only is no key; a root device is read.
	routes[testServer2] = ok(`{"name":"ns2.ip-1-2-4.eu","rescueSshKey":"  ","rootDevice":"/dev/sda1"}`)
	_, s2, _ = listDedicatedServers(t, routes)
	assert.False(t, s2.RescueSshKeyConfigured.Data)
	assert.True(t, s2.RescueSshKey.IsNull())
	assert.Equal(t, "/dev/sda1", s2.RootDevice.Data)
}

// backupStorageRoutes gives the first server backup storage with three
// access rules, the last of which was removed between the list and the
// detail read and answers 404. The second server has no backup storage
// route and answers 404.
// Synthetic: from the baremetal API schema (dedicated.server.BackupFtp,
// ipBlock[], dedicated.server.BackupFtpAcl); no target showed this. The
// backup server name and the units of quota and usage are illustrative.
func backupStorageRoutes() map[string]apiRoute {
	routes := dedicatedRoutes()
	b := testServer1 + "/features/backupFTP"
	routes[b] = ok(`{"ftpBackupName":"ftpback-example-10.example.net","type":"included",
		"quota":{"unit":"GB","value":500},"usage":{"unit":"%","value":101},"readOnlyDate":"2024-05-02T08:00:00+02:00"}`)
	routes[b+"/access"] = ok(`["192.0.2.10/32","203.0.113.0/24","198.51.100.9/32"]`)
	routes[b+"/access/192.0.2.10/32"] = ok(`{"ipBlock":"192.0.2.10/32","ftp":true,"nfs":false,"cifs":false,
		"isApplied":true,"lastUpdate":"2024-03-01T10:00:00+01:00"}`)
	routes[b+"/access/203.0.113.0/24"] = ok(`{"ipBlock":"203.0.113.0/24","nfs":true,"cifs":true,"isApplied":false,"lastUpdate":null}`)
	return routes
}

func TestDedicatedServerBackupStorage(t *testing.T) {
	s1, s2, api := listDedicatedServers(t, backupStorageRoutes())

	enabled := s1.GetBackupStorageEnabled()
	require.NoError(t, enabled.Error)
	assert.True(t, enabled.Data)
	name := s1.GetBackupStorageName()
	require.NoError(t, name.Error)
	assert.Equal(t, "ftpback-example-10.example.net", name.Data)
	kind := s1.GetBackupStorageType()
	require.NoError(t, kind.Error)
	assert.Equal(t, "included", kind.Data)
	readOnly := s1.GetBackupStorageReadOnlyAt()
	require.NoError(t, readOnly.Error)
	require.NotNil(t, readOnly.Data)
	assert.True(t, readOnly.Data.Equal(time.Date(2024, 5, 2, 6, 0, 0, 0, time.UTC)))
	// The four fields share one read.
	assert.Equal(t, 1, api.hitCount(testServer1+"/features/backupFTP"))

	// Synthetic: a server whose backup storage route answers 404 has no
	// backup storage: false, not null, and the detail fields are null.
	enabled = s2.GetBackupStorageEnabled()
	require.NoError(t, enabled.Error)
	assert.False(t, enabled.Data)
	assert.False(t, s2.BackupStorageEnabled.IsNull())
	require.NoError(t, s2.GetBackupStorageName().Error)
	assert.True(t, s2.BackupStorageName.IsNull())
	require.NoError(t, s2.GetBackupStorageType().Error)
	assert.True(t, s2.BackupStorageType.IsNull())
	require.NoError(t, s2.GetBackupStorageReadOnlyAt().Error)
	assert.True(t, s2.BackupStorageReadOnlyAt.IsNull())
	assert.Equal(t, 1, api.hitCount(testServer2+"/features/backupFTP"))
	rules := s2.GetBackupStorageAccessRules()
	require.NoError(t, rules.Error)
	assert.Empty(t, rules.Data)
}

func TestDedicatedServerBackupStorageWritable(t *testing.T) {
	// Synthetic: readOnlyDate is nullable in dedicated.server.BackupFtp; a
	// writable backup storage has no read-only time, not year 1.
	routes := backupStorageRoutes()
	routes[testServer1+"/features/backupFTP"] = ok(`{"ftpBackupName":"ftpback-example-10.example.net","type":"storage","readOnlyDate":null}`)
	s1, _, _ := listDedicatedServers(t, routes)
	readOnly := s1.GetBackupStorageReadOnlyAt()
	require.NoError(t, readOnly.Error)
	assert.True(t, s1.BackupStorageReadOnlyAt.IsNull())
	assert.Equal(t, "storage", s1.GetBackupStorageType().Data)
}

func TestDedicatedServerBackupStorageAccessRules(t *testing.T) {
	s1, _, _ := listDedicatedServers(t, backupStorageRoutes())
	rules := s1.GetBackupStorageAccessRules()
	require.NoError(t, rules.Error)
	// The third block answers 404 on its detail read and is skipped.
	require.Len(t, rules.Data, 2)

	host := rules.Data[0].(*mqlOvhcloudDedicatedServerBackupStorageAccessRule)
	assert.Equal(t, "192.0.2.10/32", host.IpBlock.Data)
	assert.True(t, host.FtpEnabled.Data)
	assert.False(t, host.NfsEnabled.Data)
	assert.False(t, host.NfsEnabled.IsNull())
	assert.False(t, host.CifsEnabled.Data)
	assert.False(t, host.CifsEnabled.IsNull())
	assert.True(t, host.Applied.Data)
	require.NotNil(t, host.UpdatedAt.Data)
	assert.True(t, host.UpdatedAt.Data.Equal(time.Date(2024, 3, 1, 9, 0, 0, 0, time.UTC)))

	// Synthetic: a rule without the ftp property. What the API left out is
	// null, so `ftpEnabled == false` does not pass for it.
	block := rules.Data[1].(*mqlOvhcloudDedicatedServerBackupStorageAccessRule)
	assert.Equal(t, "203.0.113.0/24", block.IpBlock.Data)
	assert.True(t, block.FtpEnabled.IsNull())
	assert.True(t, block.NfsEnabled.Data)
	assert.True(t, block.CifsEnabled.Data)
	assert.False(t, block.Applied.Data)
	assert.False(t, block.Applied.IsNull())
	assert.Nil(t, block.UpdatedAt.Data)
}

func TestDedicatedServerBackupStorageAccessRuleIDsAreUniquePerServer(t *testing.T) {
	// Synthetic: two servers each allow the same block with different
	// protocols. With the server missing from the id, the second would read
	// back the first rule (FTP allowed) from the cache.
	routes := backupStorageRoutes()
	b := testServer2 + "/features/backupFTP"
	routes[b+"/access"] = ok(`["192.0.2.10/32"]`)
	routes[b+"/access/192.0.2.10/32"] = ok(`{"ipBlock":"192.0.2.10/32","ftp":false,"nfs":true,"cifs":false,"isApplied":true}`)
	s1, s2, _ := listDedicatedServers(t, routes)
	first := s1.GetBackupStorageAccessRules()
	require.NoError(t, first.Error)
	second := s2.GetBackupStorageAccessRules()
	require.NoError(t, second.Error)
	require.Len(t, second.Data, 1)
	a := first.Data[0].(*mqlOvhcloudDedicatedServerBackupStorageAccessRule)
	c := second.Data[0].(*mqlOvhcloudDedicatedServerBackupStorageAccessRule)
	assert.NotEqual(t, a.MqlID(), c.MqlID())
	assert.True(t, a.FtpEnabled.Data)
	assert.False(t, c.FtpEnabled.Data)
	assert.True(t, c.NfsEnabled.Data)

	assert.NotEqual(t, backupStorageAccessID("ns1", "192.0.2.10/32"), backupStorageAccessID("ns1", "192.0.2.11/32"))
}

func TestDedicatedServerIpmi(t *testing.T) {
	// Synthetic: from the baremetal API schema (dedicated.server.Ipmi,
	// dedicated.server.IpmiSupportedFeatures); no target showed this.
	routes := dedicatedRoutes()
	routes[testServer1+"/features/ipmi"] = ok(`{"activated":true,"supportedFeatures":{"kvmipHtml5URL":true,
		"kvmipJnlp":false,"serialOverLanSshKey":true,"serialOverLanURL":false}}`)
	s1, s2, api := listDedicatedServers(t, routes)

	enabled := s1.GetIpmiEnabled()
	require.NoError(t, enabled.Error)
	assert.True(t, enabled.Data)
	methods := s1.GetIpmiAccessMethods()
	require.NoError(t, methods.Error)
	assert.Equal(t, []any{"kvmipHtml5URL", "serialOverLanSshKey"}, methods.Data)
	// Both fields share one read, and the route that answers with a console
	// session is never asked.
	assert.Equal(t, 1, api.hitCount(testServer1+"/features/ipmi"))
	assert.Equal(t, 0, api.hitCount(testServer1+"/features/ipmi/access"))

	// Synthetic: a server whose IPMI route answers 404. Nothing was read,
	// so both fields are null and `ipmiEnabled == false` does not pass.
	require.NoError(t, s2.GetIpmiEnabled().Error)
	assert.True(t, s2.IpmiEnabled.IsNull())
	require.NoError(t, s2.GetIpmiAccessMethods().Error)
	assert.True(t, s2.IpmiAccessMethods.IsNull())

	// Synthetic: IPMI reported as not activated, without supportedFeatures.
	// False is the API's answer; the methods were not sent and are null.
	routes[testServer2+"/features/ipmi"] = ok(`{"activated":false}`)
	_, s2, _ = listDedicatedServers(t, routes)
	enabled = s2.GetIpmiEnabled()
	require.NoError(t, enabled.Error)
	assert.False(t, enabled.Data)
	assert.False(t, s2.IpmiEnabled.IsNull())
	require.NoError(t, s2.GetIpmiAccessMethods().Error)
	assert.True(t, s2.IpmiAccessMethods.IsNull())

	// Synthetic: no supported method is an empty list, not null.
	routes[testServer2+"/features/ipmi"] = ok(`{"supportedFeatures":{"kvmipHtml5URL":false}}`)
	_, s2, _ = listDedicatedServers(t, routes)
	methods = s2.GetIpmiAccessMethods()
	require.NoError(t, methods.Error)
	assert.False(t, s2.IpmiAccessMethods.IsNull())
	assert.Empty(t, methods.Data)
	require.NoError(t, s2.GetIpmiEnabled().Error)
	assert.True(t, s2.IpmiEnabled.IsNull())
}

func TestIpmiSupportedFeaturesMethods(t *testing.T) {
	// Synthetic: each property of dedicated.server.IpmiSupportedFeatures on
	// its own, decoded from JSON so a mistyped struct tag drops the method.
	cases := []struct {
		body string
		want []any
	}{
		{`{"kvmipHtml5URL":true}`, []any{"kvmipHtml5URL"}},
		{`{"kvmipJnlp":true}`, []any{"kvmipJnlp"}},
		{`{"serialOverLanSshKey":true}`, []any{"serialOverLanSshKey"}},
		{`{"serialOverLanURL":true}`, []any{"serialOverLanURL"}},
		{`{"kvmipHtml5URL":true,"kvmipJnlp":true,"serialOverLanSshKey":true,"serialOverLanURL":true}`,
			[]any{"kvmipHtml5URL", "kvmipJnlp", "serialOverLanSshKey", "serialOverLanURL"}},
		{`{}`, []any{}},
	}
	for _, c := range cases {
		var f ipmiSupportedFeatures
		require.NoError(t, json.Unmarshal([]byte(c.body), &f), c.body)
		assert.Equal(t, c.want, f.methods(), c.body)
	}
}

func TestDedicatedServerFeatureRefusedIsAnError(t *testing.T) {
	// Synthetic: a 403 without IAM details on each feature route; no target
	// showed this. A refused read must not look like "no backup storage",
	// "no access rules" or "no IPMI".
	forbidden := status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)

	routes := backupStorageRoutes()
	routes[testServer1+"/features/backupFTP"] = forbidden
	routes[testServer1+"/features/backupFTP/access"] = forbidden
	routes[testServer1+"/features/ipmi"] = forbidden
	s1, _, _ := listDedicatedServers(t, routes)
	for name, err := range map[string]error{
		"backupStorageEnabled":    s1.GetBackupStorageEnabled().Error,
		"backupStorageName":       s1.GetBackupStorageName().Error,
		"backupStorageType":       s1.GetBackupStorageType().Error,
		"backupStorageReadOnlyAt": s1.GetBackupStorageReadOnlyAt().Error,
	} {
		require.ErrorIs(t, err, llx.ErrForbidden, name)
		assert.Equal(t, []string{"dedicatedServer:apiovh:features/backupFTP/get"}, permissionsOf(t, err), name)
	}
	rules := s1.GetBackupStorageAccessRules()
	require.ErrorIs(t, rules.Error, llx.ErrForbidden)
	assert.Equal(t, []string{"dedicatedServer:apiovh:features/backupFTP/access/get"}, permissionsOf(t, rules.Error))
	for name, err := range map[string]error{
		"ipmiEnabled":       s1.GetIpmiEnabled().Error,
		"ipmiAccessMethods": s1.GetIpmiAccessMethods().Error,
	} {
		require.ErrorIs(t, err, llx.ErrForbidden, name)
		assert.Equal(t, []string{"dedicatedServer:apiovh:features/ipmi/get"}, permissionsOf(t, err), name)
	}

	// One refused rule fails the rule list: a shorter list would hide the
	// block behind it.
	routes = backupStorageRoutes()
	routes[testServer1+"/features/backupFTP/access/203.0.113.0/24"] = forbidden
	s1, _, _ = listDedicatedServers(t, routes)
	rules = s1.GetBackupStorageAccessRules()
	require.ErrorIs(t, rules.Error, llx.ErrForbidden)
}

func TestDedicatedServerFeatureOnlyNotFoundIsAbsence(t *testing.T) {
	// Synthetic: a 400 on the feature routes; no target showed this. Only a
	// 404 reads as a server without the feature, any other answer is an
	// error and never false, null or an empty list.
	badRequest := status(400, `{"class":"Client::BadRequest","message":"illustrative refusal"}`)
	routes := backupStorageRoutes()
	routes[testServer1+"/features/backupFTP"] = badRequest
	routes[testServer1+"/features/backupFTP/access"] = badRequest
	routes[testServer1+"/features/ipmi"] = badRequest
	s1, _, _ := listDedicatedServers(t, routes)
	require.Error(t, s1.GetBackupStorageEnabled().Error)
	require.Error(t, s1.GetBackupStorageName().Error)
	require.Error(t, s1.GetBackupStorageAccessRules().Error)
	require.Error(t, s1.GetIpmiEnabled().Error)
	require.Error(t, s1.GetIpmiAccessMethods().Error)
}

func TestLazyFeature(t *testing.T) {
	// Synthetic: a failed read is not kept, an answer is, and "the server
	// does not have the feature" (a nil record) is an answer too.
	var f lazyFeature[ipmiRecord]
	calls := 0
	failing := func() (*ipmiRecord, error) {
		calls++
		return nil, errors.New("read failed")
	}
	_, err := f.get(failing)
	require.Error(t, err)
	absent := func() (*ipmiRecord, error) {
		calls++
		return nil, nil
	}
	rec, err := f.get(absent)
	require.NoError(t, err)
	assert.Nil(t, rec)
	rec, err = f.get(failing)
	require.NoError(t, err)
	assert.Nil(t, rec)
	assert.Equal(t, 2, calls)
}
