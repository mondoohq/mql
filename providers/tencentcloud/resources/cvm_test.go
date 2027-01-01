// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	cvm "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cvm/v20170312"
)

func TestCvmInstanceArgsLoginDefaults(t *testing.T) {
	// Synthetic: field names from the Instance data type
	// (https://www.tencentcloud.com/document/api/213/15753); no target showed this.
	port := int64(22)
	inst := cvmInstanceArgs("ap-guangzhou", &cvm.Instance{
		InstanceId:       strPtr("ins-login"),
		DefaultLoginUser: strPtr("ubuntu"),
		DefaultLoginPort: &port,
		StopChargingMode: strPtr("STOP_CHARGING"),
	})
	assert.Equal(t, "ubuntu", inst["defaultLoginUser"].Value)
	assert.Equal(t, int64(22), inst["defaultLoginPort"].Value)
	assert.Equal(t, "STOP_CHARGING", inst["stopChargingMode"].Value)

	// Synthetic: an answer that omits them reads as null, not as "" or port 0.
	bare := cvmInstanceArgs("ap-guangzhou", &cvm.Instance{InstanceId: strPtr("ins-bare")})
	assert.Nil(t, bare["defaultLoginUser"].Value)
	assert.Nil(t, bare["defaultLoginPort"].Value)
	assert.Nil(t, bare["stopChargingMode"].Value)
}

func TestInstanceKeyIDs(t *testing.T) {
	// Synthetic: no target showed these.
	assert.Empty(t, instanceKeyIDs(&cvm.Instance{}), "no login settings")
	assert.Empty(t, instanceKeyIDs(&cvm.Instance{LoginSettings: &cvm.LoginSettings{}}), "password login only")
	// A nil, an empty, and a repeated entry are dropped.
	inst := &cvm.Instance{LoginSettings: &cvm.LoginSettings{
		KeyIds: []*string{strPtr("skey-a"), nil, strPtr(""), strPtr("skey-b"), strPtr("skey-a")},
	}}
	assert.Equal(t, []string{"skey-a", "skey-b"}, instanceKeyIDs(inst))
}

func TestUniqueKeyPairs(t *testing.T) {
	// Synthetic: the same key pair listed by two regions, and a record
	// without an ID; no target showed this.
	got := uniqueKeyPairs([]*cvm.KeyPair{
		{KeyId: strPtr("skey-a"), KeyName: strPtr("first")},
		{KeyId: strPtr("skey-b")},
		{KeyId: strPtr("skey-a"), KeyName: strPtr("repeat")},
		{KeyName: strPtr("no-id")},
	})
	if assert.Len(t, got, 2) {
		assert.Equal(t, "first", *got[0].KeyName, "the first listing of a key pair is kept")
		assert.Equal(t, "skey-b", *got[1].KeyId)
	}
}

func TestCvmKeyPairArgsNeverReadsPrivateKey(t *testing.T) {
	// Synthetic: DescribeKeyPairs does not return the private key; this
	// guards against a record that carries one anyway. No target showed this.
	kp := &cvm.KeyPair{KeyId: strPtr("skey-priv"), PrivateKey: strPtr("private-half-must-not-appear")}
	for name, v := range cvmKeyPairArgs(kp) {
		assert.NotContains(t, v.String(), "private-half", "field %s carries the private key", name)
	}
}
