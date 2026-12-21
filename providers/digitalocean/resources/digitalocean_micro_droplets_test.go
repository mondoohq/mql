// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/digitalocean/connection"
)

// Synthetic: a discovered MicroDroplet asset carries its id in the
// micro-droplet connection option, which init reads when no id is given.
func TestInitMicroDropletFromConnectionOption(t *testing.T) {
	rt := statusRuntime(t, map[string]route{
		"/v2/microvms/md-1": {200, `{"microvm":{"id":"md-1","name":"web","region":"nyc1","networking":"vpc"}}`},
	})
	conn := rt.Connection.(*connection.DigitaloceanConnection)

	_, _, err := initDigitaloceanMicroDroplet(rt, map[string]*llx.RawData{})
	require.Error(t, err, "no id and no connected asset")

	conn.Conf.Options[connection.OptionMicroDroplet] = "md-1"
	_, res, err := initDigitaloceanMicroDroplet(rt, map[string]*llx.RawData{})
	require.NoError(t, err)
	md := res.(*mqlDigitaloceanMicroDroplet)
	assert.Equal(t, "md-1", md.Id.Data)
	assert.Equal(t, "web", md.Name.Data)

	_, _, err = initDigitaloceanMicroDroplet(rt, map[string]*llx.RawData{"id": llx.StringData("md-2")})
	assert.Error(t, err, "an explicit id wins over the connection option")
}

func TestMicroDropletIsPublic(t *testing.T) {
	cases := []struct {
		name       string
		networking godo.MicroVMNetworking
		want       bool
	}{
		{"public mode is reachable", godo.MicroVMNetworkingPublic, true},
		{"vpc mode is not", godo.MicroVMNetworkingVPC, false},
		// A placement the API does not name must not read as private. An
		// instance we cannot place is reported as exposed so it surfaces in
		// an audit rather than passing silently.
		{"unknown mode errs toward exposure", godo.MicroVMNetworkingUnknown, true},
		{"empty mode errs toward exposure", godo.MicroVMNetworking(""), true},
		// Only the literal vpc placement makes an instance private, so the
		// comparison must not be defeated by casing.
		{"uppercase vpc is still vpc", godo.MicroVMNetworking("VPC"), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, microDropletIsPublic(c.networking))
		})
	}
}

func TestMicroDropletArgs(t *testing.T) {
	enabled := true
	md := &godo.MicroVM{
		ID:         "md-1",
		Name:       "api",
		Region:     "nyc3",
		State:      godo.MicroVMStateRunning,
		Size:       &godo.MicroVMSize{CPU: 1, Memory: 1024},
		Networking: godo.MicroVMNetworkingVPC,
		Source:     &godo.MicroVMSource{OCIRef: "registry.digitalocean.com/team/api:1.4"},
		URLs:       []godo.MicroVMURL{{Hostname: "md-1.micro.example.com", Default: true}},
		AutoPause:  &godo.AutoPauseConfig{Enabled: &enabled, IdleTimeout: "5m"},
		AutoResume: &enabled,
		Created:    "2026-01-02T15:04:05Z",
	}

	args, err := microDropletArgs(md)
	require.NoError(t, err)

	assert.Equal(t, "digitalocean.microDroplet/md-1", args["__id"].Value)
	assert.Equal(t, "md-1", args["id"].Value)
	assert.Equal(t, "api", args["name"].Value)
	assert.Equal(t, "nyc3", args["region"].Value)
	assert.Equal(t, "running", args["state"].Value)
	assert.Equal(t, "vpc", args["networking"].Value)
	assert.Equal(t, "registry.digitalocean.com/team/api:1.4", args["image"].Value)
	assert.Equal(t, "md-1.micro.example.com", args["endpoint"].Value)
	// The API reports no size slug any more, so the deprecated field is null
	// rather than a string made up from the CPU and memory values.
	assert.Nil(t, args["size"].Value)
	assert.Equal(t, true, args["autoPauseEnabled"].Value)
	assert.Equal(t, "5m", args["autoPauseIdleTimeout"].Value)
	assert.Equal(t, true, args["autoResumeEnabled"].Value)
	assert.NotNil(t, args["createdAt"].Value)
}

func TestMicroDropletArgs_AbsentOptionals(t *testing.T) {
	// A MicroDroplet with no auto-pause block configured. The absent
	// pointers must decode to the safe reading — the instance does not pause
	// itself — rather than to a null that would make `autoPauseEnabled &&
	// autoResumeEnabled` pass vacuously.
	args, err := microDropletArgs(&godo.MicroVM{
		ID:         "md-2",
		Networking: godo.MicroVMNetworkingPublic,
	})
	require.NoError(t, err)

	// An instance started from a checkpoint carries no image reference and
	// one with no URLs serves on no address.
	assert.Equal(t, "", args["image"].Value)
	assert.Equal(t, "", args["endpoint"].Value)

	assert.Equal(t, false, args["autoPauseEnabled"].Value)
	assert.Equal(t, "", args["autoPauseIdleTimeout"].Value)
	assert.Equal(t, false, args["autoResumeEnabled"].Value)
	// No egress policy means egress is unrestricted.
	assert.Equal(t, "allow", args["egressDefaultAction"].Value)
	assert.Equal(t, []any{}, args["egressRules"].Value)
	// An absent timestamp must stay null. Decoding "" to the zero time would
	// report 1 January year 1 as a real creation date.
	assert.Nil(t, args["createdAt"].Value)

	// No size block means the hardware is unknown, not zero.
	assert.Nil(t, args["vcpus"].Value)
	assert.Nil(t, args["memoryMib"].Value)
	assert.Nil(t, args["diskGb"].Value)
	assert.Equal(t, []any{}, args["ports"].Value)
	assert.Equal(t, []any{}, args["urls"].Value)
	assert.Equal(t, []any{}, args["tags"].Value)
}

func TestMicroDropletArgs_HardwareAndIngressDecode(t *testing.T) {
	// API-shaped MicroVM record, decoded through the SDK's own struct tags.
	raw := `{
		"id": "md-3",
		"name": "worker",
		"region": "sfo3",
		"state": "failed",
		"size": {"cpu": 2, "memory": 4096, "disk": 50},
		"urls": [
			{"hostname": "md-3.micro.example.com", "port": 8080, "default": true, "status": "ACTIVE"},
			{"hostname": "alt.example.com", "port": 9090, "status": "PENDING"}
		],
		"ports": [8080, 9090],
		"failure_reason": "image pull failed",
		"networking": "public",
		"http_protocol": "http2",
		"tags": ["env:prod", "team:web"]
	}`
	var md godo.MicroVM
	require.NoError(t, json.Unmarshal([]byte(raw), &md))

	args, err := microDropletArgs(&md)
	require.NoError(t, err)

	assert.Equal(t, int64(2), args["vcpus"].Value)
	assert.Equal(t, int64(4096), args["memoryMib"].Value)
	assert.Equal(t, int64(50), args["diskGb"].Value)
	assert.Equal(t, []any{int64(8080), int64(9090)}, args["ports"].Value)
	assert.Equal(t, "http2", args["httpProtocol"].Value)
	assert.Equal(t, []any{"env:prod", "team:web"}, args["tags"].Value)
	assert.Equal(t, "image pull failed", args["failureReason"].Value)
	assert.Equal(t, []any{
		map[string]any{"hostname": "md-3.micro.example.com", "port": int64(8080), "default": true, "status": "ACTIVE"},
		map[string]any{"hostname": "alt.example.com", "port": int64(9090), "default": false, "status": "PENDING"},
	}, args["urls"].Value)
}

func TestMicroDropletArgs_EmptyIDRejected(t *testing.T) {
	// An empty id would build the cache key "digitalocean.microDroplet/",
	// which every id-less instance would share, so the whole listing would
	// collapse onto whichever arrived first.
	_, err := microDropletArgs(&godo.MicroVM{Name: "no-id"})
	require.Error(t, err)
}

func TestMicroVMEndpoint(t *testing.T) {
	// The default URL wins even when it is not listed first.
	assert.Equal(t, "app.example.com", microVMEndpoint([]godo.MicroVMURL{
		{Hostname: "md-1.micro.example.com"},
		{Hostname: "app.example.com", Default: true},
	}))
	// Without a default, the first URL is the address.
	assert.Equal(t, "md-1.micro.example.com", microVMEndpoint([]godo.MicroVMURL{
		{Hostname: "md-1.micro.example.com"},
		{Hostname: "app.example.com"},
	}))
	assert.Equal(t, "", microVMEndpoint(nil))
}

func TestMicroDropletArgs_EgressPolicyDecode(t *testing.T) {
	// Synthetic: API-shaped egress_policy block decoded through the SDK's
	// struct tags; no live MicroDroplet with a policy was available.
	raw := `{
		"id": "md-4",
		"networking": "public",
		"egress_policy": {
			"default_action": "deny",
			"rules": [
				{"domain": "*.github.com"},
				{"ip": "203.0.113.7"}
			]
		}
	}`
	var md godo.MicroVM
	require.NoError(t, json.Unmarshal([]byte(raw), &md))

	args, err := microDropletArgs(&md)
	require.NoError(t, err)

	assert.Equal(t, "deny", args["egressDefaultAction"].Value)
	assert.Equal(t, []any{
		map[string]any{"domain": "*.github.com", "ip": ""},
		map[string]any{"domain": "", "ip": "203.0.113.7"},
	}, args["egressRules"].Value)
}

func TestMicroVMEgressDefaultAction(t *testing.T) {
	cases := []struct {
		name   string
		policy *godo.MicroVMEgressPolicy
		want   string
	}{
		// Synthetic: no policy means unrestricted egress, which must read as
		// allow so a check requiring deny fails on it.
		{"no policy is unrestricted", nil, "allow"},
		// Synthetic: a policy without a default action gets the API default.
		{"policy without action defaults to deny", &godo.MicroVMEgressPolicy{
			Rules: []godo.MicroVMEgressRule{{Domain: "example.com"}},
		}, "deny"},
		{"explicit allow", &godo.MicroVMEgressPolicy{DefaultAction: godo.MicroVMEgressActionAllow}, "allow"},
		{"explicit deny", &godo.MicroVMEgressPolicy{DefaultAction: godo.MicroVMEgressActionDeny}, "deny"},
		// Synthetic: casing must not defeat `egressDefaultAction == "deny"`.
		{"uppercase deny", &godo.MicroVMEgressPolicy{DefaultAction: "DENY"}, "deny"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, microVMEgressDefaultAction(c.policy))
		})
	}
}

func TestMicroVMEgressRules_AbsentPolicy(t *testing.T) {
	// Synthetic: no policy and a policy with no rules both list nothing,
	// never null, so `egressRules.length` stays queryable.
	assert.Equal(t, []any{}, microVMEgressRules(nil))
	assert.Equal(t, []any{}, microVMEgressRules(&godo.MicroVMEgressPolicy{DefaultAction: godo.MicroVMEgressActionDeny}))
}

// Synthetic: the access token list in the shape godo's own test serves; no live account was checked.
func TestMicroDropletAccessTokens(t *testing.T) {
	rt := statusRuntime(t, map[string]route{
		"/v2/microvms/aaa-111/access_tokens": {200, `{"access_tokens":[
			{"id":"tok-1","micro_vm_id":"aaa-111","name":"alice","created_at":"2026-10-21T14:02:11Z"},
			{"id":"tok-2","micro_vm_id":"aaa-111","name":"bob","created_at":"2026-10-22T14:02:11Z","expires_at":"2026-11-21T14:02:11Z"}
		]}`},
	})
	md := &mqlDigitaloceanMicroDroplet{MqlRuntime: rt, Id: strVal("aaa-111")}
	out, err := md.accessTokens()
	require.NoError(t, err)
	require.Len(t, out, 2)

	alice := out[0].(*mqlDigitaloceanMicroDropletAccessToken)
	assert.Equal(t, "alice", alice.Name.Data)
	require.NotNil(t, alice.CreatedAt.Data)
	assert.Nil(t, alice.ExpiresAt.Data, "a token without an expiry never expires and reads null")

	bob := out[1].(*mqlDigitaloceanMicroDropletAccessToken)
	require.NotNil(t, bob.ExpiresAt.Data)
	assert.Equal(t, "2026-11-21T14:02:11Z", bob.ExpiresAt.Data.UTC().Format("2006-01-02T15:04:05Z"))

	// Token ids are scoped to their instance, so the key carries both.
	assert.NotEqual(t, alice.__id, bob.__id)
	assert.Contains(t, alice.__id, "aaa-111")
}

// Synthetic: an instance deleted since it was listed has no tokens; a refusal is an error; no live account was checked.
func TestMicroDropletAccessTokensNotFoundAndForbidden(t *testing.T) {
	rt := statusRuntime(t, map[string]route{})
	out, err := (&mqlDigitaloceanMicroDroplet{MqlRuntime: rt, Id: strVal("gone")}).accessTokens()
	require.NoError(t, err)
	assert.Equal(t, []any{}, out)

	rt = statusRuntime(t, map[string]route{
		"/v2/microvms/aaa-111/access_tokens": {403, `{"id":"forbidden","message":"denied"}`},
	})
	_, err = (&mqlDigitaloceanMicroDroplet{MqlRuntime: rt, Id: strVal("aaa-111")}).accessTokens()
	require.Error(t, err)
}

// Synthetic: fork lineage as godo v1.247 decodes it; no forked instance was scanned.
func TestMicroDropletArgs_ForkLineage(t *testing.T) {
	forked, err := microDropletArgs(&godo.MicroVM{ID: "md-2", ForkID: "fork-aaa", ForkedFrom: "md-1"})
	require.NoError(t, err)
	assert.Equal(t, "fork-aaa", forked["forkId"].Value)

	root, err := microDropletArgs(&godo.MicroVM{ID: "md-1"})
	require.NoError(t, err)
	assert.Nil(t, root["forkId"].Value)
}

func TestMicroVMEgressRuleArgs(t *testing.T) {
	// Synthetic: one domain rule and one address rule in the API shape; the
	// live account has no Micro Droplets.
	var p godo.MicroVMEgressPolicy
	require.NoError(t, json.Unmarshal([]byte(`{"rules":[{"domain":"api.example.com"},{"ip":"192.0.2.10"}]}`), &p))
	require.Len(t, p.Rules, 2)

	d, err := microVMEgressRuleArgs("md-1", p.Rules[0])
	require.NoError(t, err)
	assert.Equal(t, "api.example.com", d["domain"].Value)
	assert.Nil(t, d["ip"].Value)

	ip, err := microVMEgressRuleArgs("md-1", p.Rules[1])
	require.NoError(t, err)
	assert.Nil(t, ip["domain"].Value)
	assert.Equal(t, "192.0.2.10", ip["ip"].Value)
	assert.NotEqual(t, d["__id"].Value, ip["__id"].Value)
}

// Synthetic: privileged mode and image mounts in the shape of godo v1.260 MicroVM JSON; no live account was checked.
func TestMicroDropletArgs_PrivilegedAndImageMounts(t *testing.T) {
	var md godo.MicroVM
	require.NoError(t, json.Unmarshal([]byte(`{
		"id":"aaa-111","name":"builder","privileged":true,
		"image_mounts":[
			{"oci_ref":"docker.io/library/golang:1.26","target":"/opt/go"},
			{"oci_ref":"registry.digitalocean.com/team/tools:v2","target":"/opt/tools"}
		]
	}`), &md))
	args, err := microDropletArgs(&md)
	require.NoError(t, err)
	assert.Equal(t, true, args["privileged"].Value)

	rt := statusRuntime(t, map[string]route{})
	res, err := newMicroDroplet(rt, &md)
	require.NoError(t, err)
	mounts, err := res.imageMounts()
	require.NoError(t, err)
	require.Len(t, mounts, 2)
	first := mounts[0].(*mqlDigitaloceanMicroDropletImageMount)
	second := mounts[1].(*mqlDigitaloceanMicroDropletImageMount)
	assert.Equal(t, "docker.io/library/golang:1.26", first.Image.Data)
	assert.Equal(t, "/opt/go", first.Target.Data)
	assert.Equal(t, "registry.digitalocean.com/team/tools:v2", second.Image.Data)
	assert.Equal(t, "/opt/tools", second.Target.Data)
	assert.NotEqual(t, first.__id, second.__id)
	assert.Contains(t, first.__id, "aaa-111")
}

// Synthetic: an instance created without privileged mode or mounts omits both keys; no live account was checked.
func TestMicroDropletArgs_NoPrivilegedNoMounts(t *testing.T) {
	var md godo.MicroVM
	require.NoError(t, json.Unmarshal([]byte(`{"id":"bbb-222","name":"web"}`), &md))
	args, err := microDropletArgs(&md)
	require.NoError(t, err)
	assert.Equal(t, false, args["privileged"].Value, "an omitted privileged flag is an unprivileged instance")

	rt := statusRuntime(t, map[string]route{})
	res, err := newMicroDroplet(rt, &md)
	require.NoError(t, err)
	mounts, err := res.imageMounts()
	require.NoError(t, err)
	assert.Equal(t, []any{}, mounts)
}
