// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestKeyCredentialByKeyID(t *testing.T) {
	// Synthetic: key IDs are GUIDs; Graph writes them in lower case, and the
	// comparison must not depend on that.
	signing := &mqlMicrosoftKeyCredential{KeyId: plugin.TValue[string]{Data: "0f2c6d6e-2a6b-4b8e-9d55-8a7e4b0c1f11"}}
	encryption := &mqlMicrosoftKeyCredential{KeyId: plugin.TValue[string]{Data: "6a1d2c3b-4e5f-4a7b-8c9d-0e1f2a3b4c5d"}}
	creds := []any{signing, encryption}

	assert.Same(t, encryption, keyCredentialByKeyID(creds, "6a1d2c3b-4e5f-4a7b-8c9d-0e1f2a3b4c5d"))
	assert.Same(t, encryption, keyCredentialByKeyID(creds, "6A1D2C3B-4E5F-4A7B-8C9D-0E1F2A3B4C5D"))
	assert.Nil(t, keyCredentialByKeyID(creds, ""), "token encryption not configured")
	assert.Nil(t, keyCredentialByKeyID(creds, "11111111-1111-1111-1111-111111111111"), "no credential with that key ID")
	assert.Nil(t, keyCredentialByKeyID(nil, "6a1d2c3b-4e5f-4a7b-8c9d-0e1f2a3b4c5d"))
}
