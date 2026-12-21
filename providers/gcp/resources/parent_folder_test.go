// Copyright Mondoo, Inc. 2026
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

func TestParentFolderFromId(t *testing.T) {
	folderScopes := []string{cloudresourcemanager.CloudPlatformReadOnlyScope, iam.CloudPlatformScope, compute.CloudPlatformScope}

	t.Run("readable folder", func(t *testing.T) {
		env := setupTestEnv(t, folderScopes)
		env.Mux.HandleFunc("/v3/folders/123", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"name":"folders/123","displayName":"my-folder","parent":"organizations/456","state":"ACTIVE"}`))
		})

		f, err := parentFolderFromId("folders/123", env.Runtime)
		require.NoError(t, err)
		require.NotNil(t, f)
		assert.Equal(t, "123", f.Id.Data)
		assert.Equal(t, "my-folder", f.Name.Data)
	})

	// The identity can read the project but not its folder. The folder must
	// come back as null rather than fail every field queried with it.
	t.Run("unreadable folder", func(t *testing.T) {
		env := setupTestEnv(t, folderScopes)
		env.Mux.HandleFunc("/v3/folders/123", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":403,"message":"Permission 'resourcemanager.folders.get' denied","status":"PERMISSION_DENIED"}}`))
		})

		f, err := parentFolderFromId("folders/123", env.Runtime)
		require.NoError(t, err)
		assert.Nil(t, f)
	})

	t.Run("parent is not a folder", func(t *testing.T) {
		f, err := parentFolderFromId("organizations/456", nil)
		require.NoError(t, err)
		assert.Nil(t, f)
	})
}
