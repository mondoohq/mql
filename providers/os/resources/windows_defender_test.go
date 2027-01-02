// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/registry"
	"go.mondoo.com/mql/providers/os/resources/windows"
	"go.mondoo.com/mql/utils/syncx"
)

// windows.defender.status and windows.defender.preferences are both field paths
// on windows.defender and registered resource names in their own right. Without
// an Init the dotted form instantiates the sub-resource, the parent's accessor
// never runs, and every field reads null - so a check reading "antivirus is
// enabled" off windows.defender.status.antivirusEnabled reports null on a host
// where Defender is running and protecting the machine.
func TestWindowsDefenderSingletonsAreReachableByTheirOwnPath(t *testing.T) {
	for _, path := range []string{"windows.defender.status", "windows.defender.preferences"} {
		t.Run(path, func(t *testing.T) {
			_, isField := getDataFields[path]
			require.True(t, isField, "%s should be a field path on windows.defender", path)

			factory, isResource := resourceFactories[path]
			require.True(t, isResource, "%s should also be a registered resource name", path)

			assert.NotNil(t, factory.Init,
				"%s resolves to the resource, not the field, so without an Init every field reads null", path)
		})
	}
}

// seedPrefs installs an already-fetched Get-MpPreference result onto a resource
// that CreateResource may have returned from the runtime cache, where another
// goroutine can already be reading it. This asserts what seedPrefs itself
// guarantees: concurrent seeds and reads are race-free, a reader never observes
// fetched as true with a nil prefs, and a second seed does not replace a result
// already handed out.
//
// It does not reproduce the unlocked-write bug this replaced. That write lived
// in preferences(), which needs a live runtime and connection to reach, so the
// race there is established by reading the code rather than by this test.
func TestWindowsDefenderPreferencesSeedIsSynchronized(t *testing.T) {
	const workers = 16

	p := &mqlWindowsDefenderPreferences{}
	seeded := &windows.MpPreference{ScanParameters: 2}

	// A start barrier, so the seeders and the readers actually overlap rather
	// than running one after another.
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range workers {
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			p.seedPrefs(seeded)
		}()
		go func() {
			defer wg.Done()
			<-start
			prefs, err, ok := p.peekPrefs()
			if ok {
				assert.NoError(t, err)
				assert.NotNil(t, prefs, "fetched was observed true with a nil prefs")
			}
		}()
	}
	close(start)
	wg.Wait()

	prefs, err := p.getPrefs()
	require.NoError(t, err)
	require.NotNil(t, prefs)
	assert.Equal(t, int64(2), prefs.ScanParameters)

	// A later seed must not replace what has already been handed out.
	p.seedPrefs(&windows.MpPreference{ScanParameters: 99})
	prefs, err = p.getPrefs()
	require.NoError(t, err)
	assert.Equal(t, int64(2), prefs.ScanParameters)
}

func defenderPolicyItems(values map[string]int64) map[string]registry.RegistryKeyItem {
	res := make(map[string]registry.RegistryKeyItem, len(values))
	for k, v := range values {
		res[strings.ToLower(k)] = registry.RegistryKeyItem{
			Key:   k,
			Value: registry.RegistryKeyValue{Kind: registry.DWORD, Number: v},
		}
	}
	return res
}

// Current Defender platforms report none of the LocalSettingOverride*
// preferences through Get-MpPreference, so each field must come from the
// Group Policy value WindowsDefender.admx defines for it.
func TestResolveLocalSettingOverrides(t *testing.T) {
	t.Run("not configured is null", func(t *testing.T) {
		o := resolveLocalSettingOverrides(&windows.MpPreference{}, &defenderPolicy{})
		assert.Equal(t, defenderOverrides{}, o)
	})

	t.Run("each field reads its own policy value", func(t *testing.T) {
		pol := &defenderPolicy{
			realTime: defenderPolicyItems(map[string]int64{
				"LocalSettingOverrideDisableRealtimeMonitoring": 1,
				"LocalSettingOverrideDisableBehaviorMonitoring": 0,
				"LocalSettingOverrideDisableIOAVProtection":     1,
				"LocalSettingOverrideDisableOnAccessProtection": 0,
			}),
			spynet: defenderPolicyItems(map[string]int64{"LocalSettingOverrideSpynetReporting": 1}),
			scan: defenderPolicyItems(map[string]int64{
				"LocalSettingOverrideScanParameters":   0,
				"LocalSettingOverrideScheduleDay":      1,
				"LocalSettingOverrideAvgCPULoadFactor": 0,
			}),
		}
		o := resolveLocalSettingOverrides(&windows.MpPreference{}, pol)

		check := func(name string, got *bool, want bool) {
			require.NotNil(t, got, name)
			assert.Equal(t, want, *got, name)
		}
		check("realtimeMonitoring", o.realtimeMonitoring, true)
		check("disableBehaviorMonitoring", o.disableBehaviorMonitoring, false)
		check("disableIOAVProtection", o.disableIOAVProtection, true)
		check("disableOnAccessProtection", o.disableOnAccessProtection, false)
		check("spynetReporting", o.spynetReporting, true)
		check("scanParameters", o.scanParameters, false)
		check("scanScheduleDay", o.scanScheduleDay, true)
		check("avgCPULoadFactor", o.avgCPULoadFactor, false)
		assert.Nil(t, o.disableIntrusionPreventionSystem, "Group Policy has no setting for this override")
	})

	t.Run("a value under the wrong subkey is not read", func(t *testing.T) {
		pol := &defenderPolicy{
			scan: defenderPolicyItems(map[string]int64{"LocalSettingOverrideDisableRealtimeMonitoring": 1}),
		}
		o := resolveLocalSettingOverrides(&windows.MpPreference{}, pol)
		assert.Nil(t, o.realtimeMonitoring)
	})

	t.Run("a reported preference wins over the policy", func(t *testing.T) {
		f := false
		pol := &defenderPolicy{
			realTime: defenderPolicyItems(map[string]int64{"LocalSettingOverrideDisableRealtimeMonitoring": 1}),
		}
		o := resolveLocalSettingOverrides(&windows.MpPreference{LocalSettingOverrideRealtimeMonitoring: &f}, pol)
		require.NotNil(t, o.realtimeMonitoring)
		assert.False(t, *o.realtimeMonitoring)
	})
}

// Get-MpPreference does not report these settings at all, so each must come
// from the Group Policy value and subkey WindowsDefender.admx defines for it.
func TestPolicyOrPref(t *testing.T) {
	yes, no := true, false
	nis := func(v int64) map[string]registry.RegistryKeyItem {
		return defenderPolicyItems(map[string]int64{"EnableConvertWarnToBlock": v})
	}
	const name = "EnableConvertWarnToBlock"

	t.Run("the policy wins over the false Get-MpPreference reports", func(t *testing.T) {
		got := policyOrPref(nis(1), name, &no)
		require.NotNil(t, got)
		assert.True(t, *got)
	})

	t.Run("a policy turning it off wins too", func(t *testing.T) {
		got := policyOrPref(nis(0), name, &yes)
		require.NotNil(t, got)
		assert.False(t, *got)
	})

	t.Run("without the policy the preference stands", func(t *testing.T) {
		got := policyOrPref(nil, name, &yes)
		require.NotNil(t, got)
		assert.True(t, *got)
	})

	t.Run("neither is null", func(t *testing.T) {
		assert.Nil(t, policyOrPref(nil, name, nil))
	})
}

func TestResolveDefenderPolicyOnly(t *testing.T) {
	t.Run("not configured is null", func(t *testing.T) {
		assert.Equal(t, defenderPolicyOnly{}, resolveDefenderPolicyOnly(&defenderPolicy{}))
	})

	t.Run("each field reads its own policy value", func(t *testing.T) {
		pol := &defenderPolicy{
			root:     defenderPolicyItems(map[string]int64{"DisableRoutinelyTakingAction": 1}),
			realTime: defenderPolicyItems(map[string]int64{"DisableScanOnRealtimeEnable": 0}),
			scan: defenderPolicyItems(map[string]int64{
				"DisablePackedExeScanning":            1,
				"DaysUntilAggressiveCatchupQuickScan": 7,
			}),
			features: defenderPolicyItems(map[string]int64{"PassiveRemediation": 1}),
		}
		got := resolveDefenderPolicyOnly(pol)

		require.NotNil(t, got.disableRoutinelyTakingAction)
		assert.True(t, *got.disableRoutinelyTakingAction)
		require.NotNil(t, got.disableScanOnRealtimeEnable)
		assert.False(t, *got.disableScanOnRealtimeEnable)
		require.NotNil(t, got.disablePackedExeScanning)
		assert.True(t, *got.disablePackedExeScanning)
		require.NotNil(t, got.daysUntilAggressiveCatchupQuickScan)
		assert.Equal(t, int64(7), *got.daysUntilAggressiveCatchupQuickScan)
		require.NotNil(t, got.passiveRemediation)
		assert.Equal(t, int64(1), *got.passiveRemediation)
	})

	t.Run("passive remediation keeps the CSP bitmask", func(t *testing.T) {
		pol := &defenderPolicy{features: defenderPolicyItems(map[string]int64{"PassiveRemediation": 0x4})}
		got := resolveDefenderPolicyOnly(pol)
		require.NotNil(t, got.passiveRemediation)
		assert.Equal(t, int64(4), *got.passiveRemediation)
	})

	t.Run("a value under the wrong subkey is not read", func(t *testing.T) {
		pol := &defenderPolicy{
			// DisableRoutinelyTakingAction lives on the root key, the others
			// under Real-Time Protection, Scan and Features.
			scan:     defenderPolicyItems(map[string]int64{"DisableRoutinelyTakingAction": 1, "PassiveRemediation": 1}),
			root:     defenderPolicyItems(map[string]int64{"DisablePackedExeScanning": 1, "DaysUntilAggressiveCatchupQuickScan": 7}),
			realTime: defenderPolicyItems(map[string]int64{"PassiveRemediation": 1}),
			features: defenderPolicyItems(map[string]int64{"DisableScanOnRealtimeEnable": 1}),
		}
		assert.Equal(t, defenderPolicyOnly{}, resolveDefenderPolicyOnly(pol))
	})
}

// A standard user gets Defender's placeholder sentence instead of the
// exclusion lists. It must not reach MQL as an exclusion.
func TestDefenderList(t *testing.T) {
	// Measured: Windows Server 2025 de-DE, standard user, 2026-12-06.
	withheld := []string{"N/A: Must be an administrator to view exclusions"}

	t.Run("structured errors", func(t *testing.T) {
		// ReadFeatures only sets the StructuredErrors flag; restore it as found
		was := plugin.StructuredErrors()
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		t.Cleanup(func() {
			if !was {
				plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
			}
		})

		list, isWithheld, err := defenderList(withheld)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
		assert.True(t, isWithheld)
		assert.Nil(t, list)

		var field plugin.TValue[[]any]
		setDefenderListWithheld(&field, isWithheld, err)
		assert.Equal(t, err, field.Error)
		assert.True(t, field.IsNull())
	})

	t.Run("v13 behavior", func(t *testing.T) {
		require.False(t, plugin.StructuredErrors())
		list, isWithheld, err := defenderList(withheld)
		require.NoError(t, err)
		assert.True(t, isWithheld)
		assert.Nil(t, list)

		// Null, not an empty list: paths.none(...) must not pass on a host
		// whose exclusions could not be read.
		field := plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
		setDefenderListWithheld(&field, isWithheld, err)
		assert.NoError(t, field.Error)
		assert.True(t, field.IsNull())
		assert.Nil(t, field.Data)
	})

	// Measured: the same host as administrator, with one test exclusion.
	list, isWithheld, err := defenderList([]string{`C:\mqlexcl-test`})
	require.NoError(t, err)
	assert.False(t, isWithheld)
	assert.Equal(t, []any{`C:\mqlexcl-test`}, list)
	field := plugin.TValue[[]any]{Data: list, State: plugin.StateIsSet}
	setDefenderListWithheld(&field, isWithheld, err)
	assert.False(t, field.IsNull())
}

// defenderPrefsConn answers Get-MpPreference with a fixture and leaves every
// other command to the mock, which fails it.
type defenderPrefsConn struct {
	*mock.Connection
	stdout     string
	exitStatus int
}

func (c *defenderPrefsConn) RunCommand(command string) (*shared.Command, error) {
	_, payload, ok := strings.Cut(command, "-EncodedCommand ")
	if ok {
		if raw, err := base64.StdEncoding.DecodeString(payload); err == nil {
			u16 := make([]uint16, len(raw)/2)
			for i := range u16 {
				u16[i] = binary.LittleEndian.Uint16(raw[2*i:])
			}
			if strings.Contains(string(utf16.Decode(u16)), "Get-MpPreference") {
				return &shared.Command{
					Command:    command,
					Stdout:     bytes.NewBufferString(c.stdout),
					Stderr:     &bytes.Buffer{},
					ExitStatus: c.exitStatus,
				}, nil
			}
		}
	}
	return c.Connection.RunCommand(command)
}

func defenderPrefsRuntime(t *testing.T, stdout string, exitStatus int) *plugin.Runtime {
	t.Helper()
	pf := &inventory.Platform{Name: "windows", Family: []string{"windows", "os"}}
	conn, err := mock.New(0, &inventory.Asset{Platform: pf}, mock.WithData(&mock.TomlData{}))
	require.NoError(t, err)
	return &plugin.Runtime{
		Connection: &defenderPrefsConn{Connection: conn, stdout: stdout, exitStatus: exitStatus},
		Resources:  &syncx.Map[plugin.Resource]{},
	}
}

// The settings resources are registered by names that are not fields of
// windows.defender.preferences (windows.defender.scanSettings is the field
// `scan`). Queried by that name, the resource must still carry the values
// Get-MpPreference reports instead of null for every field.
func TestWindowsDefenderSettingsByTheirOwnName(t *testing.T) {
	// Measured: Get-MpPreference on Windows Server 2016 (14393), en-US.
	data, err := os.ReadFile("windows/testdata/defender_preference_win2016.json")
	require.NoError(t, err)

	for _, name := range []string{
		"windows.defender.exclusions",
		"windows.defender.scanSettings",
		"windows.defender.realTimeSettings",
		"windows.defender.cloudSettings",
		"windows.defender.signatureSettings",
		"windows.defender.threatActionSettings",
		"windows.defender.controlledFolderAccess",
		"windows.defender.networkProtectionSettings",
		"windows.defender.behavioralNetworkBlockSettings",
		"windows.defender.localSettingOverrides",
		"windows.defender.remediationSettings",
	} {
		assert.NotNil(t, resourceFactories[name].Init, "%s needs an Init, or every field reads null by its own name", name)
	}

	// networkProtectionSettings and localSettingOverrides also read Group
	// Policy from the registry, which this connection does not answer; the
	// Init check above covers them.
	runtime := defenderPrefsRuntime(t, string(data), 0)
	get := func(name string) plugin.Resource {
		res, err := NewResource(runtime, name, map[string]*llx.RawData{})
		require.NoError(t, err, name)
		return res
	}

	scan := get("windows.defender.scanSettings").(*mqlWindowsDefenderScanSettings)
	assert.Equal(t, int64(1), scan.ScanParameters.Data)
	assert.Equal(t, int64(50), scan.ScanAvgCPULoadFactor.Data)

	realTime := get("windows.defender.realTimeSettings").(*mqlWindowsDefenderRealTimeSettings)
	assert.True(t, realTime.DisableRealtimeMonitoring.IsSet())
	assert.False(t, realTime.DisableRealtimeMonitoring.Data)

	cloud := get("windows.defender.cloudSettings").(*mqlWindowsDefenderCloudSettings)
	assert.Equal(t, int64(2), cloud.MapsReporting.Data)
	assert.Equal(t, int64(1), cloud.SubmitSamplesConsent.Data)

	signature := get("windows.defender.signatureSettings").(*mqlWindowsDefenderSignatureSettings)
	assert.True(t, signature.SignatureUpdateInterval.IsSet())

	threatActions := get("windows.defender.threatActionSettings").(*mqlWindowsDefenderThreatActionSettings)
	assert.True(t, threatActions.SevereThreatDefaultAction.IsSet())

	cfa := get("windows.defender.controlledFolderAccess").(*mqlWindowsDefenderControlledFolderAccess)
	assert.True(t, cfa.Enabled.IsSet())
	assert.Equal(t, int64(0), cfa.Enabled.Data)

	blocks := get("windows.defender.behavioralNetworkBlockSettings").(*mqlWindowsDefenderBehavioralNetworkBlockSettings)
	assert.True(t, blocks.BruteForceProtectionConfiguredState.IsSet())

	remediation := get("windows.defender.remediationSettings").(*mqlWindowsDefenderRemediationSettings)
	assert.Equal(t, int64(90), remediation.QuarantinePurgeItemsAfterDelay.Data)

	// The same instance the preferences field hands out, not a second one.
	prefs := get("windows.defender.preferences").(*mqlWindowsDefenderPreferences)
	assert.Same(t, scan, prefs.GetScan().Data)
}

// Synthetic: Get-MpPreference is absent (the availability guard exits 200);
// no audit host lacked Defender.
func TestWindowsDefenderSettingsWithoutDefender(t *testing.T) {
	runtime := defenderPrefsRuntime(t, "", 200)
	_, err := NewResource(runtime, "windows.defender.scanSettings", map[string]*llx.RawData{})
	require.Error(t, err)
	assert.ErrorIs(t, err, windows.ErrDefenderUnavailable)
}
