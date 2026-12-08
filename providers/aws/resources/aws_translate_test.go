// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	translatetypes "github.com/aws/aws-sdk-go-v2/service/translate/types"
	"github.com/stretchr/testify/assert"
)

func TestTranslateEncryptionKey(t *testing.T) {
	// Synthetic: a customer managed key, shape from the Translate API reference.
	keyType, keyID := translateEncryptionKey(&translatetypes.EncryptionKey{
		Type: translatetypes.EncryptionKeyTypeKms,
		Id:   aws.String("arn:aws:kms:us-east-1:123456789012:key/abc"),
	})
	assert.Equal(t, "KMS", *keyType)
	assert.Equal(t, "arn:aws:kms:us-east-1:123456789012:key/abc", *keyID)

	// Synthetic: no key means an AWS owned key; both stay null.
	keyType, keyID = translateEncryptionKey(nil)
	assert.Nil(t, keyType)
	assert.Nil(t, keyID)
}
