// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"
	"sync/atomic"
	"testing"

	"cloud.google.com/go/iap/apiv1/iappb"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestIAPBrandFields(t *testing.T) {
	t.Run("brand proto fields", func(t *testing.T) {
		brand := &iappb.Brand{
			Name:             "projects/123/brands/456",
			ApplicationTitle: "My App",
			SupportEmail:     "support@example.com",
			OrgInternalOnly:  true,
		}
		assert.Equal(t, "projects/123/brands/456", brand.Name)
		assert.Equal(t, "My App", brand.ApplicationTitle)
		assert.Equal(t, "support@example.com", brand.SupportEmail)
		assert.True(t, brand.OrgInternalOnly)
	})
}

func TestIAPTunnelDestGroupFields(t *testing.T) {
	t.Run("tunnel dest group with cidrs and fqdns", func(t *testing.T) {
		group := &iappb.TunnelDestGroup{
			Name:  "projects/123/iap_tunnel/locations/us-central1/destGroups/my-group",
			Cidrs: []string{"10.0.0.0/8", "172.16.0.0/12"},
			Fqdns: []string{"host1.example.com", "host2.example.com"},
		}
		assert.Equal(t, 2, len(group.Cidrs))
		assert.Equal(t, 2, len(group.Fqdns))
		assert.Equal(t, "10.0.0.0/8", group.Cidrs[0])
		assert.Equal(t, "host1.example.com", group.Fqdns[0])
	})

	t.Run("empty cidrs and fqdns", func(t *testing.T) {
		group := &iappb.TunnelDestGroup{
			Name: "projects/123/iap_tunnel/locations/us-central1/destGroups/empty",
		}
		assert.Empty(t, group.Cidrs)
		assert.Empty(t, group.Fqdns)
	})
}

// The policy above all Cloud Run services of a region is read once, however
// many services ask for it, and a refusal is kept too.
func TestIapCloudRunRegionReadsOnce(t *testing.T) {
	svc := &mqlGcpProjectIapService{ProjectId: plugin.TValue[string]{Data: testProjectId, State: plugin.StateIsSet}}
	denied := status.Error(codes.PermissionDenied, "denied")

	var reads atomic.Int32
	var wg sync.WaitGroup
	for i := range 40 {
		region := []string{"us-east1", "europe-west4"}[i%2]
		wg.Go(func() {
			got := svc.cloudRunRegion(region).cached(func() ([]any, error) {
				reads.Add(1)
				if region == "us-east1" {
					return nil, denied
				}
				return []any{}, nil
			})
			if region == "us-east1" {
				assert.Equal(t, denied, got.Error)
			} else {
				assert.NoError(t, got.Error)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int32(2), reads.Load())
}
