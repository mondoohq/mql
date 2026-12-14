// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseSystemExtensionsDb(t *testing.T) {
	t.Run("extensions without policies", func(t *testing.T) {
		// Synthetic: a database whose extensionPolicies key is missing and whose
		// extensions array holds a non-dict entry; no target showed this.
		data := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>extensions</key>
	<array>
		<dict>
			<key>identifier</key>
			<string>com.example.agent.extension</string>
			<key>teamID</key>
			<string>ABCDE12345</string>
			<key>state</key>
			<string>activated_enabled</string>
		</dict>
		<string>not a dict</string>
	</array>
</dict>
</plist>`
		extensions, policies, err := parseSystemExtensionsDb([]byte(data))
		require.NoError(t, err)
		require.Len(t, extensions, 1)
		assert.Equal(t, "com.example.agent.extension", extensions[0]["identifier"])
		assert.Empty(t, policies)
	})

	t.Run("empty database", func(t *testing.T) {
		// Synthetic: a database with neither key; no target showed this.
		extensions, policies, err := parseSystemExtensionsDb([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict/></plist>`))
		require.NoError(t, err)
		assert.Empty(t, extensions)
		assert.Empty(t, policies)
	})

	t.Run("malformed database", func(t *testing.T) {
		_, _, err := parseSystemExtensionsDb([]byte("not a plist <"))
		assert.Error(t, err)
	})
}
