// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	ecsclient "github.com/alibabacloud-go/ecs-20140526/v7/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
