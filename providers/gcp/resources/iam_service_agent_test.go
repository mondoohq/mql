// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsGoogleServiceAgent(t *testing.T) {
	for email, want := range map[string]bool{
		"service-123456789012@cloud-redis.iam.gserviceaccount.com":            true,
		"service-123456789012@gcp-sa-aiplatform.iam.gserviceaccount.com":      true,
		"service-org-123456789012@gcp-sa-ktd-hpsa.iam.gserviceaccount.com":    true,
		"service-folder-123456789012@gcp-sa-ktd-hpsa.iam.gserviceaccount.com": true,
		"123456789012@cloudservices.gserviceaccount.com":                      true,
		"my-sa@my-project.iam.gserviceaccount.com":                            false,
		"service-account@my-project.iam.gserviceaccount.com":                  false,
		"123456789012-compute@developer.gserviceaccount.com":                  false,
		"service-123456789012@example.com":                                    false,
		"not-an-email":                                                        false,
	} {
		assert.Equal(t, want, isGoogleServiceAgent(email), email)
	}
}
