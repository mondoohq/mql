// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	iaas "github.com/stackitcloud/stackit-sdk-go/services/iaas/v2api"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// boolPtr is the absent-vs-set distinction these tests are about: a *bool that
// is nil means the API reported nothing, which is not the same as false.
//
//go:fix inline
func boolPtr(b bool) *bool { return new(b) }

func assertBoolPtr(t *testing.T, name string, got, want *bool) {
	t.Helper()
	switch {
	case got == nil && want == nil:
	case got == nil:
		t.Fatalf("%s = null, want %v", name, *want)
	case want == nil:
		t.Fatalf("%s = %v, want null", name, *got)
	case *got != *want:
		t.Fatalf("%s = %v, want %v", name, *got, *want)
	}
}

func TestProtocolLabel(t *testing.T) {
	cases := []struct {
		name      string
		protoName string
		number    int64
		hasNumber bool
		want      string
	}{
		{"name only", "tcp", 0, false, "tcp"},
		{"name wins over number", "udp", 17, true, "udp"},
		{"number fallback (GRE)", "", 47, true, "47"},
		{"number zero is still a protocol", "", 0, true, "0"},
		{"neither set", "", 0, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := protocolLabel(tc.protoName, tc.number, tc.hasNumber); got != tc.want {
				t.Fatalf("protocolLabel(%q, %d, %v) = %q, want %q",
					tc.protoName, tc.number, tc.hasNumber, got, tc.want)
			}
		})
	}
}

func TestClassifyVolumeSource(t *testing.T) {
	const id = "11111111-2222-3333-4444-555555555555"
	cases := []struct {
		name                                          string
		sourceType                                    string
		wantImage, wantSnapshot, wantBkup, wantVolume string
	}{
		{"image source", "image", id, "", "", ""},
		{"snapshot source", "snapshot", "", id, "", ""},
		{"backup source stays a backup, not a snapshot", "backup", "", "", id, ""},
		// A clone used to map to nothing, which silently erased where the
		// volume's data came from.
		{"volume clone maps to the source volume", "volume", "", "", "", id},
		{"unknown type maps to nothing", "something-new", "", "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotImage, gotSnapshot, gotBackup, gotVolume := classifyVolumeSource(tc.sourceType, id)
			if gotImage != tc.wantImage || gotSnapshot != tc.wantSnapshot || gotBackup != tc.wantBkup || gotVolume != tc.wantVolume {
				t.Fatalf("classifyVolumeSource(%q, id) = (%q, %q, %q, %q), want (%q, %q, %q, %q)",
					tc.sourceType, gotImage, gotSnapshot, gotBackup, gotVolume,
					tc.wantImage, tc.wantSnapshot, tc.wantBkup, tc.wantVolume)
			}
		})
	}
}

// TestSecurityGroupRuleArgs pins the rule mapping that both the inline rules
// on a group response and the ListSecurityGroupRules items go through. The
// numeric-only protocol and the ICMP null handling are the two places a
// refactor can silently regress.
func TestSecurityGroupRuleArgs(t *testing.T) {
	decode := func(payload string) *iaas.SecurityGroupRule {
		var r iaas.SecurityGroupRule
		if err := json.Unmarshal([]byte(payload), &r); err != nil {
			t.Fatalf("decoding rule: %v", err)
		}
		return &r
	}

	t.Run("tcp ingress rule", func(t *testing.T) {
		args := securityGroupRuleArgs("sg-1", decode(`{
			"id": "rule-1", "direction": "ingress", "ethertype": "IPv4",
			"protocol": {"name": "tcp"}, "portRange": {"min": 22, "max": 22},
			"ipRange": "0.0.0.0/0", "description": "ssh"
		}`))
		if got := args["securityGroupId"].Value; got != "sg-1" {
			t.Fatalf("securityGroupId = %v, want sg-1", got)
		}
		if got := args["protocol"].Value; got != "tcp" {
			t.Fatalf("protocol = %v, want tcp", got)
		}
		if got := args["portRangeMin"].Value; got != int64(22) {
			t.Fatalf("portRangeMin = %v (%T), want 22", got, got)
		}
		if args["icmpType"].Value != nil || args["icmpCode"].Value != nil {
			t.Fatalf("icmpType/icmpCode = %v/%v, want null on a non-ICMP rule", args["icmpType"].Value, args["icmpCode"].Value)
		}
		if got := args["ipRange"].Value; got != "0.0.0.0/0" {
			t.Fatalf("ipRange = %v", got)
		}
	})

	t.Run("numeric-only protocol renders its number", func(t *testing.T) {
		args := securityGroupRuleArgs("sg-1", decode(`{"id": "rule-2", "direction": "egress", "protocol": {"number": 47}}`))
		if got := args["protocol"].Value; got != "47" {
			t.Fatalf("protocol = %v, want 47", got)
		}
	})

	t.Run("icmp rule carries type and code", func(t *testing.T) {
		args := securityGroupRuleArgs("sg-1", decode(`{"id": "rule-3", "direction": "ingress", "protocol": {"name": "icmp"}, "icmpParameters": {"type": 8, "code": 0}}`))
		if got := args["icmpType"].Value; got != int64(8) {
			t.Fatalf("icmpType = %v (%T), want 8", got, got)
		}
		if got := args["icmpCode"].Value; got != int64(0) {
			t.Fatalf("icmpCode = %v (%T), want 0 (a real code, not null)", got, got)
		}
	})

	// Synthetic: a rule edited after creation, and one never edited; no live account was checked.
	t.Run("updatedAt is read, and null when absent", func(t *testing.T) {
		args := securityGroupRuleArgs("sg-1", decode(`{"id": "rule-4", "direction": "ingress",
			"createdAt": "2026-01-01T00:00:00Z", "updatedAt": "2026-03-01T12:00:00Z"}`))
		got, ok := args["updatedAt"].Value.(*time.Time)
		if !ok || got == nil || !got.Equal(time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)) {
			t.Fatalf("updatedAt = %v, want 2026-03-01T12:00:00Z", args["updatedAt"].Value)
		}
		args = securityGroupRuleArgs("sg-1", decode(`{"id": "rule-5", "direction": "ingress", "createdAt": "2026-01-01T00:00:00Z"}`))
		if args["updatedAt"].Value != nil {
			t.Fatalf("updatedAt = %v, want null when the rule reports none", args["updatedAt"].Value)
		}
	})
}

func TestImageConfigBootFlags(t *testing.T) {
	decode := func(payload string) *iaas.ImageConfig {
		var c iaas.ImageConfig
		if err := json.Unmarshal([]byte(payload), &c); err != nil {
			t.Fatalf("decoding image config: %v", err)
		}
		return &c
	}
	// Synthetic: image configurations after the SDK's ImageConfig model; no live account was checked.
	secureBoot, uefi := imageConfigBootFlags(decode(`{"secureBoot": true, "uefi": false}`), true)
	assertBoolPtr(t, "secureBoot", secureBoot, new(true))
	assertBoolPtr(t, "uefi", uefi, new(false))

	secureBoot, uefi = imageConfigBootFlags(decode(`{"uefi": true}`), true)
	assertBoolPtr(t, "secureBoot", secureBoot, nil)
	assertBoolPtr(t, "uefi", uefi, new(true))

	secureBoot, uefi = imageConfigBootFlags(nil, false)
	assertBoolPtr(t, "secureBoot", secureBoot, nil)
	assertBoolPtr(t, "uefi", uefi, nil)
}

// TestVolumeEncryptionOf pins the key-encryption-key reference read off a
// volume: every part of it reads empty on a platform-managed volume, and the
// optional owning project is empty rather than zero-valued when absent, since
// an empty projectID is what marks the key as belonging to this project.
func TestVolumeEncryptionOf(t *testing.T) {
	decode := func(payload string) *iaas.Volume {
		var v iaas.Volume
		if err := json.Unmarshal([]byte(payload), &v); err != nil {
			t.Fatalf("decoding volume: %v", err)
		}
		return &v
	}

	t.Run("customer-managed key in the volume's own project", func(t *testing.T) {
		enc := volumeEncryptionOf(decode(`{
			"id": "vol-1", "availabilityZone": "eu01-1", "encrypted": true,
			"encryptionParameters": {
				"kekKeyId": "key-1", "kekKeyVersion": 3, "kekKeyringId": "ring-1",
				"serviceAccount": "kek@sa.stackit.cloud"
			}
		}`))
		want := volumeEncryption{keyID: "key-1", keyVersion: 3, keyRingID: "ring-1", serviceAccount: "kek@sa.stackit.cloud"}
		if enc != want {
			t.Fatalf("volumeEncryptionOf = %+v, want %+v", enc, want)
		}
		if enc.crossProject("proj-a") {
			t.Fatal("a key with no project id must read as the volume's own project")
		}
	})

	t.Run("key held in another project", func(t *testing.T) {
		enc := volumeEncryptionOf(decode(`{
			"id": "vol-2", "availabilityZone": "eu01-1",
			"encryptionParameters": {"kekKeyId": "key-2", "kekKeyVersion": 1, "kekKeyringId": "ring-2", "kekProjectId": "proj-b", "serviceAccount": "kek@sa.stackit.cloud"}
		}`))
		if enc.projectID != "proj-b" {
			t.Fatalf("projectID = %q, want proj-b", enc.projectID)
		}
		if !enc.crossProject("proj-a") {
			t.Fatal("a key in proj-b must read as cross-project from proj-a")
		}
		if enc.crossProject("proj-b") {
			t.Fatal("a key in proj-b is not cross-project from proj-b itself")
		}
	})

	t.Run("platform-managed volume has no reference at all", func(t *testing.T) {
		enc := volumeEncryptionOf(decode(`{"id": "vol-3", "availabilityZone": "eu01-1", "encrypted": true}`))
		if enc != (volumeEncryption{}) {
			t.Fatalf("volumeEncryptionOf = %+v, want all empty", enc)
		}
		if enc.crossProject("proj-a") {
			t.Fatal("an absent key must not read as cross-project")
		}
	})

	t.Run("nil volume", func(t *testing.T) {
		if enc := volumeEncryptionOf(nil); enc != (volumeEncryption{}) {
			t.Fatalf("volumeEncryptionOf(nil) = %+v, want all empty", enc)
		}
	})
}

// --- server posture fields that must stay tri-state -------------------------

// decodeServer builds an iaas.Server from a payload shaped like the one the
// GetServer endpoint returns, so these tests exercise the same JSON path the
// provider takes rather than a hand-built struct that could not catch a field
// read from the wrong place.
func decodeServer(t *testing.T, payload string) *iaas.Server {
	t.Helper()
	var s iaas.Server
	if err := json.Unmarshal([]byte(payload), &s); err != nil {
		t.Fatalf("decoding server payload: %v", err)
	}
	return &s
}

func TestServerAgentProvisioned(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    *bool
	}{
		{
			name:    "agent absent means the image default decides, which we cannot read",
			payload: `{"id":"s1","name":"web","machineType":"g1.1"}`,
			want:    nil,
		},
		{
			name:    "agent object present but provisioning unset is still unreadable",
			payload: `{"id":"s1","name":"web","machineType":"g1.1","agent":{}}`,
			want:    nil,
		},
		{
			name:    "agent provisioned",
			payload: `{"id":"s1","name":"web","machineType":"g1.1","agent":{"provisioned":true}}`,
			want:    new(true),
		},
		{
			name:    "agent explicitly not provisioned",
			payload: `{"id":"s1","name":"web","machineType":"g1.1","agent":{"provisioned":false}}`,
			want:    new(false),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := serverAgentProvisioned(decodeServer(t, tc.payload))
			assertBoolPtr(t, "serverAgentProvisioned", got, tc.want)
		})
	}
}

func TestServerAgentProvisionedNilServer(t *testing.T) {
	if got := serverAgentProvisioned(nil); got != nil {
		t.Fatalf("serverAgentProvisioned(nil) = %v, want nil", *got)
	}
}

func TestServerVmMonitoring(t *testing.T) {
	// Synthetic: payloads shaped after the SDK's ServerAgent model; no live account was checked.
	cases := []struct {
		name    string
		payload string
		want    *bool
	}{
		{"agent absent", `{"id":"s1","name":"web","machineType":"g1.1"}`, nil},
		{"agent present, monitoring unset", `{"id":"s1","name":"web","machineType":"g1.1","agent":{"provisioned":true}}`, nil},
		{"monitoring enabled", `{"id":"s1","name":"web","machineType":"g1.1","agent":{"provisioned":true,"vmMonitoring":true}}`, new(true)},
		{"monitoring disabled while the agent is provisioned", `{"id":"s1","name":"web","machineType":"g1.1","agent":{"provisioned":true,"vmMonitoring":false}}`, new(false)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertBoolPtr(t, "serverVmMonitoring", serverVmMonitoring(decodeServer(t, tc.payload)), tc.want)
		})
	}
	if got := serverVmMonitoring(nil); got != nil {
		t.Fatalf("serverVmMonitoring(nil) = %v, want nil", *got)
	}
}

func TestServerBootVolumeDeleteOnTermination(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    *bool
	}{
		{
			name:    "server booted from an image has no boot volume, so the question does not apply",
			payload: `{"id":"s1","name":"web","machineType":"g1.1","imageId":"img-1"}`,
			want:    nil,
		},
		{
			name:    "boot volume present but retention unreported",
			payload: `{"id":"s1","name":"web","machineType":"g1.1","bootVolume":{"id":"v1","size":32}}`,
			want:    nil,
		},
		{
			name:    "disk is destroyed with the server",
			payload: `{"id":"s1","name":"web","machineType":"g1.1","bootVolume":{"id":"v1","deleteOnTermination":true}}`,
			want:    new(true),
		},
		{
			name:    "disk survives the server",
			payload: `{"id":"s1","name":"web","machineType":"g1.1","bootVolume":{"id":"v1","deleteOnTermination":false}}`,
			want:    new(false),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := serverBootVolumeDeleteOnTermination(decodeServer(t, tc.payload))
			assertBoolPtr(t, "serverBootVolumeDeleteOnTermination", got, tc.want)
		})
	}
}

func TestServerBootVolumeDeleteOnTerminationNilServer(t *testing.T) {
	if got := serverBootVolumeDeleteOnTermination(nil); got != nil {
		t.Fatalf("serverBootVolumeDeleteOnTermination(nil) = %v, want nil", *got)
	}
}

func TestKeyPairPublicKeyArgs(t *testing.T) {
	// Key blobs of types golang.org/x/crypto/ssh does not know: the
	// length-prefixed type name followed by key bytes.
	blobOfType := func(keyType string) []byte {
		blob := append([]byte{0, 0, 0, byte(len(keyType))}, keyType...)
		return append(blob, 0, 0, 0, 4, 1, 2, 3, 4)
	}
	unknownType := "ssh-future@example.com"
	unknownBlob := blobOfType(unknownType)
	unknownLine := unknownType + " " + base64.StdEncoding.EncodeToString(unknownBlob)
	mldsaType := "ssh-mldsa44-ed25519@openssh.com"
	mldsaBlob := blobOfType(mldsaType)
	mldsaLine := mldsaType + " " + base64.StdEncoding.EncodeToString(mldsaBlob)

	cases := []struct {
		name          string
		publicKey     string
		wantAlgorithm any
		wantBits      any
		wantSHA256    any
	}{
		{
			// Synthetic: key generated with `ssh-keygen -t rsa -b 2048`; bits
			// and fingerprint as `ssh-keygen -l -E sha256` printed them. No
			// STACKIT project was available to read a key pair from.
			name:          "rsa 2048 with comment",
			publicKey:     "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC67hu6zSRkHZsEAs2D9h3e9TMot4vY+lOF9reKoOryCTMEaywWTsqXpLl/4osJhDoG8ScVHh+PQCyNTYJ5XCTHE84R15X6fD3E11rBMk1tBvvEEHwHuX8m7eVa+OJ0sT3tzHiA39tWpCwn2vvBsyzVMOq4nUNo5WBuXsPHFB0bQ7PZQ+9OEK8P6vgUM9tyLUexXzr/QYBZJJB1xPxuxHtKnAB2FgY41OCjISiQv13Bqytkk/Ea6raGVV59PFKfVH/JEJz8uokB7tFwGYrKr8SEBQ1/jBAf4QVkIG/wWP9l36X6gUFjB4ksj+qlSFE6djZbRW1PkBofQWtcJtVJFvtv admin@example.com",
			wantAlgorithm: "ssh-rsa",
			wantBits:      int64(2048),
			wantSHA256:    "SHA256:evNtdpEjhkynkxI378ksiJpDPfneBK398RVJGwpCuRw",
		},
		{
			// Synthetic: `ssh-keygen -t ed25519`, no comment.
			name:          "ed25519",
			publicKey:     "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICMh6vuA7qrFYbAVlym1YBUsL/eVboLEMlez86Kdiagi",
			wantAlgorithm: "ssh-ed25519",
			wantBits:      int64(256),
			wantSHA256:    "SHA256:Fx0alFNrMfGzl3iB5HkVImNF60WxQdNMAuU+oQGKk4w",
		},
		{
			// Synthetic: `ssh-keygen -t ecdsa -b 384`.
			name:          "ecdsa p-384",
			publicKey:     "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBHF1HlEOOWstEu8UcDBn7jpKUf/gCFaXxQBWqFaRuUYOJgHFZtuJa/2NRuJpfVdhy7YwbmlujuQgvu5Cv7be8yOE5RnRLAtuuZeTzRwdTuw4Our4+T2/c5EZkcvGZf5iwA== ops",
			wantAlgorithm: "ecdsa-sha2-nistp384",
			wantBits:      int64(384),
			wantSHA256:    "SHA256:NZdF6GhajFpP3m3TevpoupM//klap5WbU+dmALR0bfI",
		},
		{
			// Synthetic: a key type with no known size keeps its algorithm and
			// fingerprint, and bits is null rather than 0.
			name:          "unknown key type",
			publicKey:     unknownLine,
			wantAlgorithm: unknownType,
			wantBits:      nil,
			wantSHA256:    "SHA256:" + base64.RawStdEncoding.EncodeToString(sha256Sum(unknownBlob)),
		},
		{
			// Synthetic: an ML-DSA hybrid key under the name OpenSSH 10.5 gave
			// it, which golang.org/x/crypto/ssh does not know (v0.61 reads the
			// unsuffixed name), has the size ssh-keygen -l prints for its type.
			name:          "ML-DSA hybrid key type",
			publicKey:     mldsaLine,
			wantAlgorithm: mldsaType,
			wantBits:      int64(256),
			wantSHA256:    "SHA256:" + base64.RawStdEncoding.EncodeToString(sha256Sum(mldsaBlob)),
		},
		{
			// Synthetic: the API returned no public key.
			name:      "empty",
			publicKey: "",
		},
		{
			// Synthetic: a corrupted base64 body.
			name:      "unparseable",
			publicKey: "ssh-rsa not-base64!",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := keyPairPublicKeyArgs(tc.publicKey)
			assertRawData(t, "algorithm", args["algorithm"], types.String, tc.wantAlgorithm)
			assertRawData(t, "bits", args["bits"], types.Int, tc.wantBits)
			assertRawData(t, "fingerprintSha256", args["fingerprintSha256"], types.String, tc.wantSHA256)
		})
	}
}

func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

// assertRawData checks that a field holds want with type wantType, or is null
// when want is nil.
func assertRawData(t *testing.T, name string, got *llx.RawData, wantType types.Type, want any) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s missing", name)
	}
	if want == nil {
		if got.Value != nil {
			t.Fatalf("%s = %v, want null", name, got.Value)
		}
		return
	}
	if got.Type != wantType {
		t.Fatalf("%s type = %s, want %s", name, got.Type.Label(), wantType.Label())
	}
	if got.Value != want {
		t.Fatalf("%s = %v, want %v", name, got.Value, want)
	}
}

func TestBuildServerRegionAndAffinityGroup(t *testing.T) {
	// Synthetic: server records after the SDK's Server model; no live account was checked.
	runtime, _ := fakeRuntime(t, nil)
	var s iaas.Server
	if err := json.Unmarshal([]byte(`{"id":"srv-1","name":"web","machineType":"c1.2","availabilityZone":"eu01-1","affinityGroup":"ag-1"}`), &s); err != nil {
		t.Fatal(err)
	}
	res, err := buildServer(runtime, &s, "eu01")
	if err != nil {
		t.Fatal(err)
	}
	srv := res.(*mqlStackitServer)
	if srv.Region.Data != "eu01" || srv.cacheAffinityGroupID != "ag-1" {
		t.Fatalf("region/affinityGroup = %q/%q", srv.Region.Data, srv.cacheAffinityGroupID)
	}

	var bare iaas.Server
	if err := json.Unmarshal([]byte(`{"id":"srv-2","name":"db","machineType":"c1.2"}`), &bare); err != nil {
		t.Fatal(err)
	}
	res, err = buildServer(runtime, &bare, "eu01")
	if err != nil {
		t.Fatal(err)
	}
	srv2 := res.(*mqlStackitServer)
	ag, err := srv2.affinityGroup()
	if err != nil || ag != nil || srv2.AffinityGroup.State&plugin.StateIsNull == 0 {
		t.Fatalf("no affinity group: got (%v, %v, state %v), want null", ag, err, srv2.AffinityGroup.State)
	}
}
