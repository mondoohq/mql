// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSecretInstanceGUID(t *testing.T) {
	// Synthetic: CRN shapes from the IBM Cloud CRN format; no target showed
	// these.
	assert.Equal(t, "sm-guid", secretInstanceGUID("crn:v1:bluemix:public:secrets-manager:us-south:a/acc:sm-guid:secret:cert-1"))
	assert.Equal(t, "", secretInstanceGUID("crn:v1:bluemix:public:cloudcerts:us-south:a/acc:cm-guid:certificate:abc"), "a Certificate Manager CRN is not a secret")
	assert.Equal(t, "", secretInstanceGUID(""))
}
