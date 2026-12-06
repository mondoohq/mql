// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/os/id/networki"
	"go.mondoo.com/mql/types"
)

func TestRouteDetailData(t *testing.T) {
	// Synthetic: a detail the route source did not report reads null, not
	// an empty string that no comparison matches.
	empty := routeDetailData("")
	assert.Nil(t, empty.Value)

	// Measured: the protocol of the default route on CentOS Stream 10.
	set := routeDetailData("dhcp")
	assert.Equal(t, types.String, set.Type)
	assert.Equal(t, "dhcp", set.Value)
}

// Measured: macOS 27.2 VM, local scan as a regular user, 2026-12-05: ifconfig
// printed 02:00:00:00:00:00 for every interface. The address and the vendor
// derived from it are unknown, never the placeholder.
func TestInterfaceMAC(t *testing.T) {
	withheld := networki.Interface{Name: "en0", MACErr: networki.ErrLinkLayerRedacted}
	read := networki.Interface{Name: "en0", MACAddress: "12:0f:f3:92:83:40", Vendor: ""}

	t.Run("v13 behavior: null", func(t *testing.T) {
		assert.Nil(t, interfaceMAC(withheld).Value)
		assert.NoError(t, interfaceMAC(withheld).Error)
		assert.Nil(t, interfaceVendor(withheld).Value)
	})

	t.Run("structured errors: forbidden", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		for _, d := range []*llx.RawData{interfaceMAC(withheld), interfaceVendor(withheld)} {
			require.Error(t, d.Error)
			assert.True(t, errors.Is(d.Error, llx.ErrForbidden))
			assert.ErrorIs(t, d.Error, networki.ErrLinkLayerRedacted)
			assert.Equal(t, types.String, d.Type)
		}
	})

	t.Run("address read", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		d := interfaceMAC(read)
		assert.NoError(t, d.Error)
		assert.Equal(t, "12:0f:f3:92:83:40", d.Value)
	})
}
