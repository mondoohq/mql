// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	instance "github.com/scaleway/scaleway-sdk-go/api/instance/v1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: from https://www.scaleway.com/en/developers/api/instance/#path-instances-list-all-instances
const serverJSON = `{
	"id": "f6ed4b3a-ff8a-4a41-a0fe-9e8f3c9d2f10",
	"name": "web-1",
	"organization": "d6b8c9a2-3f44-4c3f-9a33-3c0e1f6a7b21",
	"project": "b4bd99e0-b389-11ed-afa1-0242ac120002",
	"commercial_type": "DEV1-S",
	"creation_date": "2024-05-01T08:00:00Z",
	"dynamic_ip_required": false,
	"routed_ip_enabled": true,
	"hostname": "web-1",
	"image": {"id": "9c41e95b-add2-4ef8-b1b1-af8899748eda", "name": "Ubuntu 22.04 Jammy Jellyfish", "arch": "x86_64"},
	"protected": true,
	"public_ips": [
		{"id": "ip-2", "address": "2001:db8::1", "family": "inet6", "dynamic": false},
		{"id": "ip-1", "address": "51.15.0.10", "family": "inet", "dynamic": false}
	],
	"state": "running",
	"boot_type": "local",
	"volumes": {
		"1": {"id": "vol-data", "volume_type": "l_ssd", "boot": false},
		"0": {"id": "vol-root", "volume_type": "l_ssd", "boot": true},
		"10": {"id": "vol-extra", "volume_type": "sbs_volume", "boot": false}
	},
	"security_group": {"id": "sg-1", "name": "default"},
	"arch": "x86_64",
	"zone": "fr-par-1",
	"end_of_service": false,
	"tags": ["web"]
}`

func TestServerArgs(t *testing.T) {
	var s instance.Server
	require.NoError(t, json.Unmarshal([]byte(serverJSON), &s))

	args := serverArgs(&s)
	assert.Equal(t, "scaleway.instance.server/fr-par-1/f6ed4b3a-ff8a-4a41-a0fe-9e8f3c9d2f10", args["__id"].Value)
	assert.Equal(t, "DEV1-S", args["type"].Value)
	assert.Equal(t, "running", args["state"].Value)
	assert.Equal(t, "x86_64", args["arch"].Value)
	assert.Equal(t, true, args["protected"].Value)
	assert.Equal(t, "Ubuntu 22.04 Jammy Jellyfish", args["imageName"].Value)
	assert.Equal(t, "fr-par-1", args["zone"].Value)

	assert.Equal(t, []string{"ip-2", "ip-1"}, serverPublicIPIDs(&s))
	// Slot order, numerically: "10" after "1".
	assert.Equal(t, []string{"vol-root", "vol-data", "vol-extra"}, serverVolumeIDs(&s))
}

func TestServerWithoutImage(t *testing.T) {
	// Synthetic: a server whose image was deleted; no target showed this.
	var s instance.Server
	require.NoError(t, json.Unmarshal([]byte(`{"id":"s1","zone":"nl-ams-1","image":null,"volumes":{},"public_ips":[]}`), &s))
	args := serverArgs(&s)
	assert.Equal(t, "", args["imageId"].Value)
	assert.Nil(t, args["createdAt"].Value)
	assert.Empty(t, serverPublicIPIDs(&s))
	assert.Empty(t, serverVolumeIDs(&s))
}

// Synthetic: from https://www.scaleway.com/en/developers/api/instance/#path-security-groups-list-rules
func decodeRules(t *testing.T, body string) []*instance.SecurityGroupRule {
	t.Helper()
	var resp instance.ListSecurityGroupRulesResponse
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	return resp.Rules
}

func TestRuleArgs(t *testing.T) {
	rules := decodeRules(t, `{"rules": [
		{"id": "r-ssh", "protocol": "TCP", "direction": "inbound", "action": "accept",
		 "ip_range": "0.0.0.0/0", "dest_port_from": 22, "dest_port_to": null, "position": 1, "editable": true, "zone": "fr-par-1"},
		{"id": "r-office", "protocol": "TCP", "direction": "inbound", "action": "accept",
		 "ip_range": "203.0.113.0/24", "dest_port_from": 443, "dest_port_to": 444, "position": 2, "editable": true, "zone": "fr-par-1"},
		{"id": "r-out", "protocol": "ANY", "direction": "outbound", "action": "accept",
		 "ip_range": "0.0.0.0/0", "position": 3, "editable": true, "zone": "fr-par-1"}
	], "total_count": 3}`)
	require.Len(t, rules, 3)

	ssh := ruleArgs("fr-par-1", "sg-1", rules[0])
	assert.Equal(t, "scaleway.instance.securityGroup.rule/fr-par-1/sg-1/r-ssh", ssh["__id"].Value)
	assert.Equal(t, "0.0.0.0/0", ssh["ipRange"].Value)
	assert.Equal(t, int64(22), ssh["destPortFrom"].Value)
	assert.Equal(t, llx.NilData, ssh["destPortTo"], "a single-port rule has no end port")
	assert.Equal(t, true, ssh["openToInternet"].Value)

	office := ruleArgs("fr-par-1", "sg-1", rules[1])
	assert.Equal(t, int64(444), office["destPortTo"].Value)
	assert.Equal(t, false, office["openToInternet"].Value)

	out := ruleArgs("fr-par-1", "sg-1", rules[2])
	assert.Equal(t, false, out["openToInternet"].Value, "outbound rules never admit inbound traffic")
	assert.Equal(t, llx.NilData, out["destPortFrom"])
}

func TestSecurityGroupOpenToInternet(t *testing.T) {
	// Synthetic: rule orderings; no target showed this.
	acceptSSH := `{"id":"a","protocol":"TCP","direction":"inbound","action":"accept","ip_range":"0.0.0.0/0","dest_port_from":22,"position":%d}`
	dropAll := `{"id":"d","protocol":"ANY","direction":"inbound","action":"drop","ip_range":"0.0.0.0/0","position":%d}`
	dropAll6 := `{"id":"d6","protocol":"ANY","direction":"inbound","action":"drop","ip_range":"::/0","position":%d}`
	acceptV6 := `{"id":"a6","protocol":"TCP","direction":"inbound","action":"accept","ip_range":"::/0","dest_port_from":443,"position":%d}`
	office := `{"id":"o","protocol":"TCP","direction":"inbound","action":"accept","ip_range":"203.0.113.0/24","dest_port_from":22,"position":%d}`

	cases := []struct {
		name     string
		policy   instance.SecurityGroupPolicy
		rules    string
		wantOpen bool
	}{
		{"drop default, no rules", instance.SecurityGroupPolicyDrop, `[]`, false},
		{"drop default, office only", instance.SecurityGroupPolicyDrop, `[` + sprintf(office, 1) + `]`, false},
		{"drop default, world ssh", instance.SecurityGroupPolicyDrop, `[` + sprintf(acceptSSH, 1) + `]`, true},
		{"world ssh shadowed by earlier drop-all", instance.SecurityGroupPolicyDrop, `[` + sprintf(dropAll, 1) + `,` + sprintf(acceptSSH, 2) + `]`, false},
		{"world ssh before drop-all", instance.SecurityGroupPolicyDrop, `[` + sprintf(dropAll, 2) + `,` + sprintf(acceptSSH, 1) + `]`, true},
		{"accept default, nothing dropped", instance.SecurityGroupPolicyAccept, `[]`, true},
		{"accept default, only IPv4 dropped", instance.SecurityGroupPolicyAccept, `[` + sprintf(dropAll, 1) + `]`, true},
		{"accept default, both families dropped", instance.SecurityGroupPolicyAccept, `[` + sprintf(dropAll, 1) + `,` + sprintf(dropAll6, 2) + `]`, false},
		{"drop default, IPv6 world https", instance.SecurityGroupPolicyDrop, `[` + sprintf(dropAll, 1) + `,` + sprintf(acceptV6, 2) + `]`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rules := decodeRules(t, `{"rules":`+tc.rules+`}`)
			assert.Equal(t, tc.wantOpen, securityGroupOpenToInternet(tc.policy, rules))
		})
	}
}

func TestIPNetString(t *testing.T) {
	// Synthetic: absent prefix; no target showed this.
	assert.Equal(t, "", ipNetString(scw.IPNet{}))
	assert.Equal(t, "", ipString(nil))

	var ip instance.IP
	// Synthetic: from https://www.scaleway.com/en/developers/api/instance/#path-ips-list-all-flexible-ips
	require.NoError(t, json.Unmarshal([]byte(`{"id":"ip-1","address":"51.15.0.10","prefix":"51.15.0.10/32",
		"type":"routed_ipv4","state":"attached","server":{"id":"s1","name":"web-1"},"zone":"fr-par-1"}`), &ip))
	assert.Equal(t, "51.15.0.10", ipString(ip.Address))
	assert.Equal(t, "51.15.0.10/32", ipNetString(ip.Prefix))
	assert.Equal(t, "routed_ipv4", enumString(ip.Type))
}

func TestServerPrivateNetworkIDs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/instance/ (private_nics of a server)
	var s instance.Server
	require.NoError(t, json.Unmarshal([]byte(`{"id":"s1","private_nics":[
		{"id":"nic-1","server_id":"s1","private_network_id":"pn-1","state":"available"},
		{"id":"nic-2","server_id":"s1","private_network_id":"pn-2","state":"available"},
		{"id":"nic-3","server_id":"s1","private_network_id":"pn-1","state":"available"}
	]}`), &s))
	assert.Equal(t, []string{"pn-1", "pn-2"}, serverPrivateNetworkIDs(&s))

	assert.Empty(t, serverPrivateNetworkIDs(&instance.Server{}))
}

func sprintf(format string, position int) string {
	return fmt.Sprintf(format, position)
}

func TestInstanceImageArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/instance/#path-images-list-instance-images
	var resp instance.ListImagesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"images":[
		{"id":"img-1","name":"golden-web","arch":"arm64","creation_date":"2026-05-01T00:00:00Z",
		 "modification_date":"2026-05-02T00:00:00Z","extra_volumes":{},"from_server":"srv-1",
		 "organization":"org-1","public":true,"root_volume":{"id":"snap-1","name":"root","size":20000000000,"volume_type":"l_ssd"},
		 "state":"available","project":"proj-1","tags":["golden"],"zone":"fr-par-2"},
		{"id":"img-2","name":"scratch","arch":"x86_64","from_server":"","public":false,"root_volume":null,
		 "state":"creating","project":"proj-1","tags":[],"zone":"nl-ams-1"}
	],"total_count":2}`), &resp))

	shared := instanceImageArgs(resp.Images[0])
	assert.Equal(t, "golden-web", shared["name"].Value)
	assert.Equal(t, "arm64", shared["arch"].Value)
	assert.Equal(t, true, shared["public"].Value)
	assert.Equal(t, int64(20), shared["rootVolumeSizeGb"].Value)
	assert.Equal(t, "fr-par-2", shared["zone"].Value)

	// Synthetic: a private image still being created, without a root volume.
	scratch := instanceImageArgs(resp.Images[1])
	assert.Equal(t, false, scratch["public"].Value)
	assert.Equal(t, "creating", scratch["state"].Value)
	assert.Nil(t, scratch["rootVolumeSizeGb"].Value)
}

func TestInstanceImageBlockStorageRootSize(t *testing.T) {
	// Synthetic: an image whose root volume is a Block Storage snapshot, without
	// and with a size, and a local volume of size 0; no target showed this.
	for _, tc := range []struct {
		volume string
		want   any
	}{
		{`{"id":"snap-1","size":0,"volume_type":"sbs_snapshot"}`, nil},
		{`{"id":"snap-1","size":30000000000,"volume_type":"sbs_snapshot"}`, int64(30)},
		{`{"id":"snap-1","size":0,"volume_type":"l_ssd"}`, int64(0)},
	} {
		var img instance.Image
		require.NoError(t, json.Unmarshal([]byte(`{"id":"img-3","root_volume":`+tc.volume+`}`), &img))
		assert.Equal(t, tc.want, instanceImageArgs(&img)["rootVolumeSizeGb"].Value, tc.volume)
	}
}

func TestServerImage(t *testing.T) {
	runtime := testRuntime()
	newServer := func(id string, img *instance.Image) *mqlScalewayInstanceServer {
		res, err := CreateResource(runtime, "scaleway.instance.server", map[string]*llx.RawData{
			"__id": llx.StringData("scaleway.instance.server/fr-par-1/" + id),
			"id":   llx.StringData(id),
		})
		require.NoError(t, err)
		srv := res.(*mqlScalewayInstanceServer)
		srv.cacheImage = img
		return srv
	}

	// The image comes from the copy embedded in the server answer.
	var s instance.Server
	require.NoError(t, json.Unmarshal([]byte(serverJSON), &s))
	img, err := newServer("s1", s.Image).image()
	require.NoError(t, err)
	require.NotNil(t, img)
	assert.Equal(t, "9c41e95b-add2-4ef8-b1b1-af8899748eda", img.Id.Data)
	assert.Equal(t, "Ubuntu 22.04 Jammy Jellyfish", img.Name.Data)

	// Synthetic: a server without an image reads null, and says so.
	srv := newServer("s2", nil)
	img, err = srv.image()
	require.NoError(t, err)
	assert.Nil(t, img)
	assert.True(t, srv.Image.State&plugin.StateIsNull != 0)
}

// userDataClient is a client against an API that answers every request with
// the given status and body, and records the paths it was asked for.
func userDataClient(t *testing.T, status int, body string) (*scw.Client, *[]string) {
	t.Helper()
	var mu sync.Mutex
	paths := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	client, err := scw.NewClient(
		scw.WithAuth("SCWXXXXXXXXXXXXXXXXX", "11111111-1111-1111-1111-111111111111"),
		scw.WithAPIURL(srv.URL),
		scw.WithHTTPClient(srv.Client()),
	)
	require.NoError(t, err)
	return client, &paths
}

func TestListServerUserDataKeys(t *testing.T) {
	// Synthetic: the answer shape of
	// https://www.scaleway.com/en/developers/api/instance/ (user data of a server)
	// with the keys out of order; no target showed this.
	client, paths := userDataClient(t, http.StatusOK, `{"user_data": ["ssh-host-fingerprints", "cloud-init", "bootstrap"]}`)
	keys, err := listServerUserDataKeys(instance.NewAPI(client), scw.ZoneFrPar1, "f6ed4b3a-ff8a-4a41-a0fe-9e8f3c9d2f10")
	require.NoError(t, err)
	assert.Equal(t, []string{"bootstrap", "cloud-init", "ssh-host-fingerprints"}, keys)
	assert.True(t, hasCloudInitKey(keys))
	// One call, for the key names only: the content of a key (a request
	// below user_data/) is never asked for.
	assert.Equal(t, []string{"GET /instance/v1/zones/fr-par-1/servers/f6ed4b3a-ff8a-4a41-a0fe-9e8f3c9d2f10/user_data"}, *paths)
}

func TestListServerUserDataKeysWithoutUserData(t *testing.T) {
	// Synthetic: a server with no user data, answered as an empty list, as
	// null and as an absent field; no target showed which one the API uses.
	for _, body := range []string{`{"user_data": []}`, `{"user_data": null}`, `{}`} {
		client, _ := userDataClient(t, http.StatusOK, body)
		keys, err := listServerUserDataKeys(instance.NewAPI(client), scw.ZoneFrPar1, "srv-1")
		require.NoError(t, err, body)
		// An empty list, not nil: the field reads [] and not null.
		assert.Equal(t, []string{}, keys, body)
		assert.False(t, hasCloudInitKey(keys), body)
	}
}

func TestListServerUserDataKeysRefused(t *testing.T) {
	// Synthetic: the API refuses the listing. The error is classified and
	// no key list comes back, so the presence predicate cannot be read as
	// false from it; no target showed this.
	client, _ := userDataClient(t, http.StatusForbidden, `{"type": "permissions_denied", "message": "insufficient permissions"}`)
	keys, err := listServerUserDataKeys(instance.NewAPI(client), scw.ZoneFrPar1, "srv-1")
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	assert.Nil(t, keys)
}

func TestUserDataKeyNames(t *testing.T) {
	// Synthetic: a nil answer; no target showed this.
	assert.Equal(t, []string{}, userDataKeyNames(nil))
	// Synthetic: a repeated and an empty key name are dropped, the rest is
	// sorted; no target showed this.
	assert.Equal(t, []string{"a", "cloud-init"},
		userDataKeyNames(&instance.ListServerUserDataResponse{UserData: []string{"cloud-init", "", "a", "cloud-init"}}))
}

func TestHasCloudInitKey(t *testing.T) {
	// Synthetic: the key is present among others.
	assert.True(t, hasCloudInitKey([]string{"bootstrap", "cloud-init"}))
	// Synthetic: no keys at all, and a nil list.
	assert.False(t, hasCloudInitKey([]string{}))
	assert.False(t, hasCloudInitKey(nil))
	// Synthetic: names that only resemble the key do not count; no target
	// showed this.
	assert.False(t, hasCloudInitKey([]string{"cloud-init-backup", "Cloud-Init", "cloud_init"}))
}
