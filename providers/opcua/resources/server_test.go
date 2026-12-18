// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/gopcua/opcua/ua"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestServerStatusArgs(t *testing.T) {
	allNull := func(t *testing.T, res map[string]*llx.RawData) {
		for _, k := range []string{"buildInfo", "currentTime", "startTime", "state"} {
			require.Contains(t, res, k)
			assert.Nil(t, res[k].Value, k)
		}
	}

	t.Run("full status", func(t *testing.T) {
		// Synthetic: a running server reporting build info and both times.
		start := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
		now := start.Add(time.Hour)
		v := ua.MustVariant(ua.NewExtensionObject(&ua.ServerStatusDataType{
			StartTime:   start,
			CurrentTime: now,
			State:       ua.ServerStateRunning,
			BuildInfo:   &ua.BuildInfo{ProductName: "test server", SoftwareVersion: "1.2.3"},
		}))
		res := serverStatusArgs(v)
		assert.Equal(t, &start, res["startTime"].Value)
		assert.Equal(t, &now, res["currentTime"].Value)
		assert.Equal(t, "ServerStateRunning", res["state"].Value)
		bi, ok := res["buildInfo"].Value.(map[string]any)
		require.True(t, ok)
		assert.Equal(t, "test server", bi["ProductName"])
		assert.Equal(t, "1.2.3", bi["SoftwareVersion"])
	})

	t.Run("unset times and build info are null", func(t *testing.T) {
		// Synthetic: a server that leaves StartTime, CurrentTime and BuildInfo unset.
		v := ua.MustVariant(ua.NewExtensionObject(&ua.ServerStatusDataType{State: ua.ServerStateSuspended}))
		res := serverStatusArgs(v)
		assert.Nil(t, res["startTime"].Value)
		assert.Nil(t, res["currentTime"].Value)
		assert.Nil(t, res["buildInfo"].Value)
		assert.Equal(t, "ServerStateSuspended", res["state"].Value)
	})

	t.Run("no value", func(t *testing.T) {
		// Synthetic: the ServerStatus variable has no value.
		allNull(t, serverStatusArgs(nil))
	})

	t.Run("not an extension object", func(t *testing.T) {
		// Synthetic: a server that returns a scalar for ServerStatus.
		allNull(t, serverStatusArgs(ua.MustVariant(int32(42))))
	})

	t.Run("other extension object", func(t *testing.T) {
		// Synthetic: a server that returns a different structure for ServerStatus.
		allNull(t, serverStatusArgs(ua.MustVariant(ua.NewExtensionObject(&ua.BuildInfo{ProductName: "x"}))))
	})
}
