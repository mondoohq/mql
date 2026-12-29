// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	ecsclient "github.com/alibabacloud-go/ecs-20140526/v7/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestEcsMetadataEndpointEnabled(t *testing.T) {
	strPtr := func(s string) *string { return &s }

	t.Run("enabled maps to true", func(t *testing.T) {
		got := ecsMetadataEndpointEnabled(strPtr("enabled"))
		require.NotNil(t, got)
		assert.True(t, *got)
	})

	t.Run("disabled maps to false", func(t *testing.T) {
		got := ecsMetadataEndpointEnabled(strPtr("disabled"))
		require.NotNil(t, got)
		assert.False(t, *got)
	})

	// A nil or unrecognized value must stay null. Collapsing it to false would
	// report the metadata endpoint as switched off on every instance whose
	// MetadataOptions the API omitted, which reads as hardened when it is not.
	t.Run("nil stays null", func(t *testing.T) {
		assert.Nil(t, ecsMetadataEndpointEnabled(nil))
	})

	t.Run("unrecognized value stays null", func(t *testing.T) {
		assert.Nil(t, ecsMetadataEndpointEnabled(strPtr("")))
		assert.Nil(t, ecsMetadataEndpointEnabled(strPtr("Enabled")))
		assert.Nil(t, ecsMetadataEndpointEnabled(strPtr("optional")))
	})
}

// TestEcsSecureBootEnabled decodes the SecurityOptions block of a
// DescribeInstances record through the SDK's JSON tags. An instance without
// the block must read null, not false.
func TestEcsSecureBootEnabled(t *testing.T) {
	decode := func(t *testing.T, raw string) *ecsclient.DescribeInstancesResponseBodyInstancesInstance {
		var inst ecsclient.DescribeInstancesResponseBodyInstancesInstance
		require.NoError(t, json.Unmarshal([]byte(raw), &inst))
		return &inst
	}
	// Synthetic: shape from the DescribeInstances API reference; no live
	// instance was available.
	on := decode(t, `{"InstanceId":"i-bp1x","SecurityOptions":{"EnableSecureBoot":true}}`)
	assert.Equal(t, new(true), ecsSecureBootEnabled(on.SecurityOptions))
	off := decode(t, `{"InstanceId":"i-bp1y","SecurityOptions":{"EnableSecureBoot":false}}`)
	assert.Equal(t, new(false), ecsSecureBootEnabled(off.SecurityOptions))
	// Synthetic: instance types without Secure Boot support omit the block.
	absent := decode(t, `{"InstanceId":"i-bp1z"}`)
	assert.Nil(t, ecsSecureBootEnabled(absent.SecurityOptions))
	empty := decode(t, `{"InstanceId":"i-bp1w","SecurityOptions":{}}`)
	assert.Nil(t, ecsSecureBootEnabled(empty.SecurityOptions))
}

func TestEcsKeyPairArgs(t *testing.T) {
	const (
		ed25519Key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIATxrDDkLHMi0EMdsCES8icnsrbj+2ra3lsm2cjefUA7 alice@laptop"
		rsa2048Key = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCzWUJ5o5nE8AvOzLTV45xJ7b7U3vcH3idgxSQRGumbgXR0JY2O36R6Da6reu+sy1Nio3QjHNX/0prUscJli/N1F8g512wDFwhbFtIUW5J3J4Np2PuGJftxjD119w4uanp47E7kj76IX1TuS86RyZXAAlOJ3BWIrDR/TCoCEdYfCl8yydaIv8Ook5ip1qjZi7JP/RtXagiFOTtvbOmUBeTFz2hDalk6un+l0V4sOE3taULMfaFRwhBi+XeNlnfSmsl1+Bp/T3qJMxLsgRV1AEhwg6hestMGN49TB/YIogiMhAcM8ACF47HIxDMeoNxZJmuRg2tTkDLh4DAG02czba0l"
	)
	// Key types x/crypto/ssh does not know: the blob only has to start with
	// the type named on the line.
	keyOfType := func(keyType string) string {
		blob := binary.BigEndian.AppendUint32(nil, uint32(len(keyType)))
		blob = append(blob, keyType...)
		blob = append(blob, 0, 0, 0, 4, 1, 2, 3, 4)
		return keyType + " " + base64.StdEncoding.EncodeToString(blob)
	}
	unknownType := "ssh-future@example.com"
	unknownKey := keyOfType(unknownType)
	mldsaType := "ssh-mldsa44-ed25519@openssh.com"
	mldsaKey := keyOfType(mldsaType)

	// decode reads one KeyPair entry the way the SDK decodes a
	// DescribeKeyPairs response body.
	decode := func(t *testing.T, raw string) *ecsclient.DescribeKeyPairsResponseBodyKeyPairsKeyPair {
		t.Helper()
		var body ecsclient.DescribeKeyPairsResponseBody
		require.NoError(t, json.Unmarshal([]byte(`{"KeyPairs":{"KeyPair":[`+raw+`]},"TotalCount":1}`), &body))
		require.Len(t, body.KeyPairs.KeyPair, 1)
		return body.KeyPairs.KeyPair[0]
	}
	quote := func(s string) string {
		b, _ := json.Marshal(s)
		return string(b)
	}

	tests := []struct {
		name          string
		raw           string
		wantPublicKey any
		wantAlgorithm any
		wantBits      any
	}{
		// Synthetic: response shape from the DescribeKeyPairs API reference
		// with IncludePublicKey=true; no Alibaba Cloud account was queried.
		{
			name:          "ed25519",
			raw:           `{"KeyPairName":"ops","KeyPairFingerPrint":"89:f0:ba:62:ac:6c:a8:8c:40:6c:1b:4e:0c:d4:5c:47","CreationTime":"2023-09-04T08:33Z","ResourceGroupId":"rg-amnhr7u7c7hj****","PublicKey":` + quote(ed25519Key) + `}`,
			wantPublicKey: ed25519Key,
			wantAlgorithm: "ssh-ed25519",
			wantBits:      int64(256),
		},
		// Synthetic: an RSA key pair imported with ImportKeyPair.
		{
			name:          "rsa 2048",
			raw:           `{"KeyPairName":"ops","PublicKey":` + quote(rsa2048Key) + `}`,
			wantPublicKey: rsa2048Key,
			wantAlgorithm: "ssh-rsa",
			wantBits:      int64(2048),
		},
		// Synthetic: a response without PublicKey (IncludePublicKey ignored).
		{
			name: "public key absent",
			raw:  `{"KeyPairName":"ops"}`,
		},
		// Synthetic: an empty PublicKey string.
		{
			name: "public key empty",
			raw:  `{"KeyPairName":"ops","PublicKey":""}`,
		},
		// Synthetic: a value that is not an OpenSSH public key.
		{
			name:          "unparseable",
			raw:           `{"KeyPairName":"ops","PublicKey":"not a key"}`,
			wantPublicKey: "not a key",
		},
		// Synthetic: a key type whose size is not known.
		{
			name:          "unknown size",
			raw:           `{"KeyPairName":"ops","PublicKey":` + quote(unknownKey) + `}`,
			wantPublicKey: unknownKey,
			wantAlgorithm: unknownType,
		},
		// Synthetic: an ML-DSA hybrid key under the name OpenSSH 10.5 gave it,
		// which golang.org/x/crypto/ssh does not know (v0.61 reads the
		// unsuffixed name), has the size ssh-keygen -l prints for its type.
		{
			name:          "ML-DSA hybrid",
			raw:           `{"KeyPairName":"ops","PublicKey":` + quote(mldsaKey) + `}`,
			wantPublicKey: mldsaKey,
			wantAlgorithm: mldsaType,
			wantBits:      int64(256),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := ecsKeyPairArgs("cn-hangzhou", decode(t, tt.raw))
			assert.Equal(t, "cn-hangzhou/ops", args["__id"].Value)
			assert.Equal(t, tt.wantPublicKey, args["publicKey"].Value)
			assert.Equal(t, tt.wantAlgorithm, args["algorithm"].Value)
			assert.Equal(t, tt.wantBits, args["bits"].Value)
		})
	}

	args := ecsKeyPairArgs("cn-hangzhou", decode(t, tests[0].raw))
	assert.Equal(t, "89:f0:ba:62:ac:6c:a8:8c:40:6c:1b:4e:0c:d4:5c:47", args["keyPairFingerPrint"].Value)
	assert.Equal(t, "rg-amnhr7u7c7hj****", args["resourceGroupId"].Value)
	assert.Equal(t, "cn-hangzhou", args["regionId"].Value)
}

// TestEcsSecuritygroupInnerAccessPolicy covers the policy that
// DescribeSecurityGroupAttribute reports next to the rules.
func TestEcsSecuritygroupInnerAccessPolicy(t *testing.T) {
	const rule = `{"Permission":[{"SecurityGroupRuleId":"sgr-example","Direction":"ingress","Policy":"Accept","IpProtocol":"TCP","PortRange":"22/22","SourceCidrIp":"10.0.0.0/8"}]}`
	group := func(t *testing.T, status int, body string) (*mqlAlicloudEcsSecuritygroup, *int) {
		t.Helper()
		calls := new(int)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			*calls++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		client, err := ecsclient.NewClient(testOpenAPIConfig(srv))
		require.NoError(t, err)
		sg := &mqlAlicloudEcsSecuritygroup{MqlRuntime: testRuntime(nil, map[string]any{"ecs/cn-shanghai": client})}
		sg.RegionId = plugin.TValue[string]{Data: "cn-shanghai", State: plugin.StateIsSet}
		sg.SecurityGroupId = plugin.TValue[string]{Data: "sg-example", State: plugin.StateIsSet}
		return sg, calls
	}

	for _, tc := range []struct {
		name, body, want string
		null             bool
	}{
		// Synthetic: a basic group, whose members reach each other by default.
		{"accept", `{"SecurityGroupId":"sg-example","InnerAccessPolicy":"Accept","Permissions":` + rule + `}`, "Accept", false},
		// Synthetic: an isolated group that has no rules at all.
		{"drop without rules", `{"SecurityGroupId":"sg-example","InnerAccessPolicy":"Drop","Permissions":{"Permission":[]}}`, "Drop", false},
		// Synthetic: an answer that leaves the policy out.
		{"absent", `{"SecurityGroupId":"sg-example","Permissions":` + rule + `}`, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sg, calls := group(t, 200, tc.body)
			v := sg.GetInnerAccessPolicy()
			require.NoError(t, v.Error)
			assert.Equal(t, tc.null, v.IsNull())
			assert.Equal(t, tc.want, v.Data)
			require.NoError(t, sg.GetPermissions().Error)
			assert.Equal(t, 1, *calls, "the policy and the rules share one call")
		})
	}

	// Synthetic: a failed call is an error, not an empty policy.
	t.Run("call failed", func(t *testing.T) {
		sg, _ := group(t, 503, `{"Code":"ServiceUnavailable","Message":"m","RequestId":"r"}`)
		require.Error(t, sg.GetInnerAccessPolicy().Error)
	})
}

// TestEcsInstanceHardeningDecode decodes the image options and network
// interface blocks of a DescribeInstances record through the SDK's JSON tags.
func TestEcsInstanceHardeningDecode(t *testing.T) {
	decode := func(t *testing.T, raw string) *ecsclient.DescribeInstancesResponseBodyInstancesInstance {
		var inst ecsclient.DescribeInstancesResponseBodyInstancesInstance
		require.NoError(t, json.Unmarshal([]byte(raw), &inst))
		return &inst
	}

	// Synthetic: shape from the SDK response model; no live instance was
	// available.
	t.Run("non-root login set", func(t *testing.T) {
		got := ecsNonRootLoginEnabled(decode(t, `{"ImageOptions": {"LoginAsNonRoot": true}}`).ImageOptions)
		require.NotNil(t, got)
		assert.True(t, *got)
	})

	// Synthetic: an explicit false is a measured fact and must not read null.
	t.Run("root login", func(t *testing.T) {
		got := ecsNonRootLoginEnabled(decode(t, `{"ImageOptions": {"LoginAsNonRoot": false}}`).ImageOptions)
		require.NotNil(t, got)
		assert.False(t, *got)
	})

	// Synthetic: an instance without the block, or with the flag left out, must
	// read null rather than claim either logon mode; no target showed this.
	t.Run("absent image options stay null", func(t *testing.T) {
		assert.Nil(t, ecsNonRootLoginEnabled(decode(t, `{"InstanceId": "i-1"}`).ImageOptions))
		assert.Nil(t, ecsNonRootLoginEnabled(decode(t, `{"ImageOptions": {}}`).ImageOptions))
	})

	// Synthetic: two interfaces, one of them without IPv6, one address listed
	// twice and one nil-valued entry; no target showed this.
	t.Run("ipv6 addresses across interfaces", func(t *testing.T) {
		inst := decode(t, `{"NetworkInterfaces": {"NetworkInterface": [
			{"NetworkInterfaceId": "eni-1", "Ipv6Sets": {"Ipv6Set": [
				{"Ipv6Address": "2408:4005:3d6:4f00::1"}, {"Ipv6Address": "2408:4005:3d6:4f00::2"}, {}]}},
			{"NetworkInterfaceId": "eni-2"},
			null,
			{"NetworkInterfaceId": "eni-3", "Ipv6Sets": {"Ipv6Set": [
				{"Ipv6Address": "2408:4005:3d6:4f00::2"}, {"Ipv6Address": "2408:4005:3d6:4f00::3"}]}}
		]}}`)
		assert.Equal(t,
			[]string{"2408:4005:3d6:4f00::1", "2408:4005:3d6:4f00::2", "2408:4005:3d6:4f00::3"},
			ecsInstanceIpv6Addresses(inst.NetworkInterfaces))
	})

	// Synthetic: an IPv4-only instance lists no IPv6 address.
	t.Run("no network interfaces", func(t *testing.T) {
		assert.Empty(t, ecsInstanceIpv6Addresses(decode(t, `{"InstanceId": "i-1"}`).NetworkInterfaces))
	})
}

// TestEcsInstanceMetadataAndLockDecode decodes the metadata options, operation
// locks and CPU options of a DescribeInstances record through the SDK's JSON
// tags.
func TestEcsInstanceMetadataAndLockDecode(t *testing.T) {
	decode := func(t *testing.T, raw string) *ecsclient.DescribeInstancesResponseBodyInstancesInstance {
		var inst ecsclient.DescribeInstancesResponseBodyInstancesInstance
		require.NoError(t, json.Unmarshal([]byte(raw), &inst))
		return &inst
	}

	// Synthetic: shape from the SDK response model; no live instance was
	// available. HttpEndpoint and InstanceMetadataTags are set to opposite
	// values so that reading the wrong one of the three fails.
	t.Run("tokens required, tags off", func(t *testing.T) {
		opts := decode(t, `{"MetadataOptions": {"HttpEndpoint": "enabled", "HttpTokens": "required", "InstanceMetadataTags": "disabled"}}`).MetadataOptions
		required := ecsMetadataTokensRequired(opts)
		require.NotNil(t, required)
		assert.True(t, *required)
		tags := ecsMetadataTagsEnabled(opts)
		require.NotNil(t, tags)
		assert.False(t, *tags)
	})

	// Synthetic: an explicit optional is a fact and must read false, not null.
	t.Run("tokens optional, tags on", func(t *testing.T) {
		opts := decode(t, `{"MetadataOptions": {"HttpEndpoint": "disabled", "HttpTokens": "optional", "InstanceMetadataTags": "enabled"}}`).MetadataOptions
		required := ecsMetadataTokensRequired(opts)
		require.NotNil(t, required)
		assert.False(t, *required)
		tags := ecsMetadataTagsEnabled(opts)
		require.NotNil(t, tags)
		assert.True(t, *tags)
	})

	// Synthetic: an instance without the block, with the values left out, or
	// with a value outside the documented set must read null rather than
	// claim plain requests are accepted; no target showed this.
	t.Run("absent or unrecognized metadata options stay null", func(t *testing.T) {
		for _, raw := range []string{
			`{"InstanceId": "i-1"}`,
			`{"MetadataOptions": {}}`,
			`{"MetadataOptions": {"HttpEndpoint": "enabled"}}`,
			`{"MetadataOptions": {"HttpTokens": "", "InstanceMetadataTags": ""}}`,
			`{"MetadataOptions": {"HttpTokens": "Required", "InstanceMetadataTags": "on"}}`,
		} {
			opts := decode(t, raw).MetadataOptions
			assert.Nil(t, ecsMetadataTokensRequired(opts), raw)
			assert.Nil(t, ecsMetadataTagsEnabled(opts), raw)
		}
	})

	// Synthetic: two locks, one reason listed twice, one entry without a
	// reason and one nil entry; no target showed this.
	t.Run("operation lock reasons", func(t *testing.T) {
		inst := decode(t, `{"OperationLocks": {"LockReason": [
			{"LockReason": "security", "LockMsg": "locked"},
			{"LockMsg": "no reason given"},
			null,
			{"LockReason": "financial"},
			{"LockReason": "security"}
		]}}`)
		assert.Equal(t, []string{"security", "financial"}, ecsOperationLockReasons(inst.OperationLocks))
	})

	// Synthetic: an unlocked instance lists no reason, with or without the
	// block.
	t.Run("no operation locks", func(t *testing.T) {
		assert.Empty(t, ecsOperationLockReasons(decode(t, `{"InstanceId": "i-1"}`).OperationLocks))
		assert.Empty(t, ecsOperationLockReasons(decode(t, `{"OperationLocks": {"LockReason": []}}`).OperationLocks))
	})

	// Synthetic: CoreCount differs from ThreadsPerCore so that reading the
	// wrong one fails.
	t.Run("threads per core", func(t *testing.T) {
		got := ecsCpuThreadsPerCore(decode(t, `{"CpuOptions": {"CoreCount": 4, "ThreadsPerCore": 1}}`).CpuOptions)
		require.NotNil(t, got)
		assert.Equal(t, int32(1), *got)
	})

	// Synthetic: an instance without CPU options must read null, not zero
	// threads; no target showed this.
	t.Run("absent cpu options stay null", func(t *testing.T) {
		assert.Nil(t, ecsCpuThreadsPerCore(decode(t, `{"InstanceId": "i-1"}`).CpuOptions))
		assert.Nil(t, ecsCpuThreadsPerCore(decode(t, `{"CpuOptions": {"CoreCount": 4}}`).CpuOptions))
	})
}

// TestEcsDiskAttachedInstanceIDs decodes the attachment data of a
// DescribeDisks record through the SDK's JSON tags.
func TestEcsDiskAttachedInstanceIDs(t *testing.T) {
	decode := func(t *testing.T, raw string) *ecsclient.DescribeDisksResponseBodyDisksDisk {
		var disk ecsclient.DescribeDisksResponseBodyDisksDisk
		require.NoError(t, json.Unmarshal([]byte(raw), &disk))
		return &disk
	}

	// Synthetic: shape from the SDK response model; no live disk was available.
	t.Run("single attachment is not listed twice", func(t *testing.T) {
		disk := decode(t, `{"DiskId": "d-1", "InstanceId": "i-1",
			"Attachments": {"Attachment": [{"InstanceId": "i-1", "Device": "/dev/xvda"}]}}`)
		assert.Equal(t, []string{"i-1"}, ecsDiskAttachedInstanceIDs(disk))
	})

	// Synthetic: a multi-attach disk leaves its own instance ID empty and names
	// the instances in the attachment list; no target showed this.
	t.Run("multi-attach disk", func(t *testing.T) {
		disk := decode(t, `{"DiskId": "d-2", "InstanceId": "", "MultiAttach": "Enabled",
			"Attachments": {"Attachment": [{"InstanceId": "i-1"}, null, {"InstanceId": "i-2"}, {}]}}`)
		assert.Equal(t, []string{"i-1", "i-2"}, ecsDiskAttachedInstanceIDs(disk))
	})

	// Synthetic: a detached disk is attached to nothing.
	t.Run("detached disk", func(t *testing.T) {
		assert.Empty(t, ecsDiskAttachedInstanceIDs(decode(t, `{"DiskId": "d-3", "Status": "Available"}`)))
	})
}

// testEcsDisk builds a disk resource the way the disk lister leaves it, with
// encrypted nil standing for a record that carried no Encrypted value.
func testEcsDisk(region, diskID string, encrypted *bool, instanceIDs ...string) *mqlAlicloudEcsDisk {
	disk := &mqlAlicloudEcsDisk{}
	disk.DiskId = plugin.TValue[string]{Data: diskID, State: plugin.StateIsSet}
	disk.Encrypted = plugin.TValue[bool]{State: plugin.StateIsSet | plugin.StateIsNull}
	if encrypted != nil {
		disk.Encrypted = plugin.TValue[bool]{Data: *encrypted, State: plugin.StateIsSet}
	}
	disk.cacheRegion = region
	disk.cacheAttachedInstanceIDs = instanceIDs
	return disk
}

func TestEcsDisksAttachedTo(t *testing.T) {
	// Synthetic: no live account was available. The same instance ID in a
	// second region and a detached disk must stay out of the result.
	own := testEcsDisk("cn-hangzhou", "d-own", new(true), "i-1")
	shared := testEcsDisk("cn-hangzhou", "d-shared", new(false), "i-2", "i-1")
	disks := []any{
		own,
		testEcsDisk("cn-hangzhou", "d-other", new(true), "i-2"),
		shared,
		testEcsDisk("cn-beijing", "d-region", new(true), "i-1"),
		testEcsDisk("cn-hangzhou", "d-detached", new(true)),
	}

	assert.Equal(t, []any{own, shared}, ecsDisksAttachedTo(disks, "cn-hangzhou", "i-1"))
	assert.Empty(t, ecsDisksAttachedTo(disks, "cn-hangzhou", "i-none"))
	// Synthetic: an instance without an ID must not collect the detached disks.
	assert.Empty(t, ecsDisksAttachedTo(disks, "cn-hangzhou", ""))
}

func TestEcsAllDisksEncrypted(t *testing.T) {
	enc := testEcsDisk("cn-hangzhou", "d-enc", new(true), "i-1")
	plain := testEcsDisk("cn-hangzhou", "d-plain", new(false), "i-1")
	unknown := testEcsDisk("cn-hangzhou", "d-unknown", nil, "i-1")

	// Synthetic: no live account was available.
	t.Run("every disk encrypted", func(t *testing.T) {
		got := ecsAllDisksEncrypted([]any{enc, enc})
		require.NotNil(t, got)
		assert.True(t, *got)
	})

	// Synthetic: one unencrypted disk decides the answer, whatever else is
	// attached and in whatever order.
	t.Run("one unencrypted disk", func(t *testing.T) {
		for _, disks := range [][]any{{enc, plain}, {plain, enc}, {unknown, plain}, {plain}} {
			got := ecsAllDisksEncrypted(disks)
			require.NotNil(t, got)
			assert.False(t, *got)
		}
	})

	// Synthetic: an instance whose disks were not visible must read null, not
	// encrypted; no target showed this.
	t.Run("no disks stays null", func(t *testing.T) {
		assert.Nil(t, ecsAllDisksEncrypted(nil))
		assert.Nil(t, ecsAllDisksEncrypted([]any{}))
	})

	// Synthetic: a disk without an encryption state must not be counted as
	// encrypted; no target showed this.
	t.Run("unknown encryption state stays null", func(t *testing.T) {
		assert.Nil(t, ecsAllDisksEncrypted([]any{unknown}))
		assert.Nil(t, ecsAllDisksEncrypted([]any{enc, unknown}))
	})
}
