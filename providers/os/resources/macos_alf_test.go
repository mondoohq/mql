// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/syncx"
)

func initAlfFromFile(t *testing.T, content string) map[string]*llx.RawData {
	t.Helper()
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			"/Library/Preferences/com.apple.alf.plist": {Content: content},
		},
	}))
	require.NoError(t, err)
	args, _, err := initMacosAlf(&plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}, nil)
	require.NoError(t, err)
	return args
}

// Measured: macOS 27.2 and 26.6.2 VMs, 2026-12-05. A preferences file holding
// only globalstate panicked the provider ("interface {} is nil, not
// []interface {}"). Each missing key is a null field.
func TestInitMacosAlfMissingKeys(t *testing.T) {
	args := initAlfFromFile(t, `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>globalstate</key><integer>0</integer></dict></plist>`)

	require.Contains(t, args, "globalState")
	assert.Equal(t, int64(0), args["globalState"].Value)
	assert.NoError(t, args["globalState"].Error)

	for _, field := range []string{
		"allowDownloadSignedEnabled", "allowSignedEnabled", "firewallUnload", "loggingEnabled",
		"loggingOption", "stealthEnabled", "version", "exceptions", "explicitAuths", "applications",
	} {
		require.Contains(t, args, field)
		assert.Nil(t, args[field].Value, field)
		assert.NoError(t, args[field].Error, field)
	}
	assert.Equal(t, types.Array(types.String), args["explicitAuths"].Type)
	assert.Equal(t, types.Array(types.Dict), args["applications"].Type)
}

// Synthetic: a key of the wrong type is an error on that field alone, and
// explicitauths entries that are not dicts with a string id are skipped.
func TestInitMacosAlfWrongTypes(t *testing.T) {
	args := initAlfFromFile(t, `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
	<key>globalstate</key><string>on</string>
	<key>stealthenabled</key><integer>1</integer>
	<key>version</key><integer>1</integer>
	<key>applications</key><dict/>
	<key>explicitauths</key><array>
		<dict><key>id</key><string>org.python.python.app</string></dict>
		<string>not a dict</string>
		<dict><key>other</key><string>no id</string></dict>
	</array>
</dict></plist>`)

	assert.Error(t, args["globalState"].Error)
	assert.Error(t, args["version"].Error)
	assert.Error(t, args["applications"].Error)
	assert.Equal(t, int64(1), args["stealthEnabled"].Value)
	assert.Equal(t, []any{"org.python.python.app"}, args["explicitAuths"].Value)
}
