// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

func firefoxPreferencesPlist(body string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>` + body + `</dict></plist>`
}

func newTestFirefoxPolicies(t *testing.T, files map[string]string) *mqlFirefoxPolicies {
	t.Helper()
	mem := afero.NewMemMapFs()
	for p, content := range files {
		writeMemFSFile(t, mem, p, []byte(content))
	}
	rt := memFSRuntimeOn(t, mem, &inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}})
	r, err := CreateResource(rt, "firefox.policies", nil)
	require.NoError(t, err)
	return r.(*mqlFirefoxPolicies)
}

const firefoxMacPolicyFile = "/Applications/Firefox.app/Contents/Resources/distribution/policies.json"

func TestFirefoxPoliciesMacPreferences(t *testing.T) {
	// Synthetic, after the setup on a macOS 26.6.2 VM: policies.json turns
	// telemetry off, the computer-wide preferences turn it back on and
	// disable studies, and a configuration profile disables telemetry again
	// and sets a nested policy.
	ff := newTestFirefoxPolicies(t, map[string]string{
		firefoxMacPolicyFile: `{"policies":{"DisableTelemetry":true,"DisablePocket":true}}`,
		"/Library/Preferences/org.mozilla.firefox.plist": firefoxPreferencesPlist(
			`<key>EnterprisePoliciesEnabled</key><true/><key>DisableFirefoxStudies</key><true/><key>DisableTelemetry</key><false/>`),
		"/Library/Managed Preferences/org.mozilla.firefox.plist": firefoxPreferencesPlist(
			`<key>DisableTelemetry</key><true/><key>DNSOverHTTPS__Enabled</key><false/>`),
	})
	assert.True(t, ff.GetConfigured().Data)
	assert.Equal(t, "file+preferences", ff.GetSource().Data)
	params := ff.GetParams()
	require.NoError(t, params.Error)
	assert.Equal(t, map[string]any{
		"DisableTelemetry":      true,
		"DisablePocket":         true,
		"DisableFirefoxStudies": true,
		"DNSOverHTTPS":          map[string]any{"Enabled": false},
	}, params.Data)

	inputs := ff.GetInputs()
	require.NoError(t, inputs.Error)
	var got []string
	for _, in := range inputs.Data {
		x := in.(*mqlFirefoxPoliciesInput)
		got = append(got, x.Source.Data+" "+x.Path.Data)
	}
	assert.Equal(t, []string{
		"file " + firefoxMacPolicyFile,
		"preferences /Library/Preferences/org.mozilla.firefox.plist",
		"preferences /Library/Managed Preferences/org.mozilla.firefox.plist",
	}, got)
}

func TestFirefoxPoliciesMacPreferencesOutrankFile(t *testing.T) {
	// Measured: the macOS 26.6.2 VM repro, policies.json {"DisableTelemetry":true}
	// and `defaults write /Library/Preferences/org.mozilla.firefox` with
	// EnterprisePoliciesEnabled, DisableFirefoxStudies true, DisableTelemetry false.
	ff := newTestFirefoxPolicies(t, map[string]string{
		firefoxMacPolicyFile: `{"policies":{"DisableTelemetry":true}}`,
		"/Library/Preferences/org.mozilla.firefox.plist": firefoxPreferencesPlist(
			`<key>EnterprisePoliciesEnabled</key><true/><key>DisableFirefoxStudies</key><true/><key>DisableTelemetry</key><false/>`),
	})
	params := ff.GetParams()
	require.NoError(t, params.Error)
	assert.Equal(t, map[string]any{"DisableTelemetry": false, "DisableFirefoxStudies": true}, params.Data)
}

func TestFirefoxPoliciesMacPreferencesOnly(t *testing.T) {
	// Measured: key names and types of an MDM-managed macOS 27.2 Mac's
	// /Library/Preferences/org.mozilla.firefox.plist, with no policies.json.
	// The values are synthetic.
	ff := newTestFirefoxPolicies(t, map[string]string{
		"/Library/Preferences/org.mozilla.firefox.plist": firefoxPreferencesPlist(
			`<key>EnterprisePoliciesEnabled</key><true/>` +
				`<key>Extensions</key><dict><key>Install</key><array><string>https://example.com/a.xpi</string></array></dict>` +
				`<key>RequestedLocales</key><array><string>en-US</string></array>`),
	})
	assert.True(t, ff.GetConfigured().Data)
	assert.Equal(t, "preferences", ff.GetSource().Data)
	assert.True(t, ff.GetFile().IsNull())
	assert.Equal(t, map[string]any{
		"Extensions":       map[string]any{"Install": []any{"https://example.com/a.xpi"}},
		"RequestedLocales": []any{"en-US"},
	}, ff.GetParams().Data)
}

func TestFirefoxPoliciesMacPreferencesDisabled(t *testing.T) {
	// Synthetic: policies in the preferences without EnterprisePoliciesEnabled,
	// which Firefox ignores.
	ff := newTestFirefoxPolicies(t, map[string]string{
		"/Library/Preferences/org.mozilla.firefox.plist": firefoxPreferencesPlist(`<key>DisableTelemetry</key><true/>`),
	})
	assert.False(t, ff.GetConfigured().Data)
	assert.Equal(t, "", ff.GetSource().Data)
	assert.True(t, ff.GetParams().IsNull())
}

func TestFirefoxPoliciesMacPreferencesMalformed(t *testing.T) {
	ff := newTestFirefoxPolicies(t, map[string]string{
		"/Library/Preferences/org.mozilla.firefox.plist": "<?xml version=\"1.0\"?><plist><dict><key>",
	})
	assert.Error(t, ff.GetConfigured().Error)
}

func TestFirefoxRegistryChildNamesQuery(t *testing.T) {
	// Synthetic: PowerShell reads a typographic quote as a single quote too.
	assert.Contains(t, firefoxRegistryChildNamesQuery("HKLM\\Mozilla\\it's l\u2019outil"),
		"('Registry::' + 'HKLM\\Mozilla\\it''s l\u2019\u2019outil')")
}
