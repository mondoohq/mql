// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/iam/v1"
)

// A disk built from a public image must resolve sourceImage with images.get
// in the image's project, without listing the services of that project, which
// the caller cannot read.
func TestDiskSourceImageFromPublicImageProject(t *testing.T) {
	env := setupTestEnv(t, []string{cloudresourcemanager.CloudPlatformReadOnlyScope, iam.CloudPlatformScope, compute.CloudPlatformScope})

	env.Mux.HandleFunc("/compute/v1/projects/debian-cloud/global/images/debian-12-bookworm-v20261201", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1234567890","name":"debian-12-bookworm-v20261201","family":"debian-12","status":"READY"}`))
	})
	env.Mux.HandleFunc("/compute/v1/projects/private-project/global/images/hidden", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":403,"message":"Required 'compute.images.get' permission","status":"PERMISSION_DENIED"}}`))
	})

	t.Run("public image", func(t *testing.T) {
		disk := &mqlGcpProjectComputeServiceDisk{MqlRuntime: env.Runtime}
		disk.cacheSourceImageUrl = "https://www.googleapis.com/compute/v1/projects/debian-cloud/global/images/debian-12-bookworm-v20261201"
		img, err := disk.sourceImage()
		require.NoError(t, err)
		require.NotNil(t, img)
		assert.Equal(t, "debian-12-bookworm-v20261201", img.Name.Data)
		assert.Equal(t, "debian-cloud", img.ProjectId.Data)
		assert.Equal(t, "debian-12", img.Family.Data)
	})

	t.Run("unreadable image is null", func(t *testing.T) {
		disk := &mqlGcpProjectComputeServiceDisk{MqlRuntime: env.Runtime}
		disk.cacheSourceImageUrl = "https://www.googleapis.com/compute/v1/projects/private-project/global/images/hidden"
		img, err := disk.sourceImage()
		require.NoError(t, err)
		assert.Nil(t, img)
	})

	t.Run("no source image is null", func(t *testing.T) {
		disk := &mqlGcpProjectComputeServiceDisk{MqlRuntime: env.Runtime}
		img, err := disk.sourceImage()
		require.NoError(t, err)
		assert.Nil(t, img)
	})
}
