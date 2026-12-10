// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package windows

import (
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseMpComputerStatus(t *testing.T) {
	data, err := os.ReadFile("testdata/defender_computer_status.json")
	require.NoError(t, err)

	status, err := ParseMpComputerStatus(data)
	require.NoError(t, err)

	assert.True(t, deref(t, status.AMServiceEnabled))
	assert.True(t, deref(t, status.AntivirusEnabled))
	assert.True(t, deref(t, status.AntispywareEnabled))
	assert.True(t, deref(t, status.RealTimeProtectionEnabled))
	assert.True(t, deref(t, status.BehaviorMonitorEnabled))
	assert.True(t, deref(t, status.IsTamperProtected))
	assert.Equal(t, "Signatures", deref(t, status.TamperProtectionSource))
	assert.Equal(t, "1.405.319.0", deref(t, status.AntivirusSignatureVersion))
	assert.Equal(t, "Off", deref(t, status.SmartAppControlState))

	// time parsing of the "/Date(ms)/" form
	ts := DefenderTime(status.AntivirusSignatureLastUpdated)
	require.NotNil(t, ts)
	assert.Equal(t, int64(1705334400), ts.Unix())

	// null time fields resolve to nil
	assert.Nil(t, DefenderTime(status.FullScanStartTime))
	assert.Nil(t, DefenderTime(status.SmartAppControlExpiration))
}

// Measured: Windows 10 Enterprise LTSC 2021 (19044.7850), stock Defender
// platform 4.18.1909.6, `Get-MpComputerStatus | ConvertTo-Json -Compress` run as
// administrator, 2026-12-06. The platform reports 34 properties. Only
// ComputerID was replaced and the CIM wrappers removed.
//
// Signatures are 2629 days old, yet the platform has no
// DefenderSignaturesOutOfDate property. Every property it lacks must decode to
// nil so windows.defender.status reads null, never false: a false
// defenderSignaturesOutOfDate passes an "up to date" check on this host.
func TestParseMpComputerStatus_StockLTSC2021Platform(t *testing.T) {
	status, err := ParseMpComputerStatus(readFixture(t, "defender_computer_status_win10ltsc2021.json"))
	require.NoError(t, err)

	assert.Nil(t, status.AMRunningMode)
	assert.Nil(t, status.DefenderSignaturesOutOfDate)
	assert.Nil(t, status.DeviceControlDefaultEnforcement)
	assert.Nil(t, status.DeviceControlState)
	assert.Nil(t, status.FullScanOverdue)
	assert.Nil(t, status.FullScanRequired)
	assert.Nil(t, status.FullScanSignatureVersion)
	assert.Nil(t, status.ProductStatus)
	assert.Nil(t, status.QuickScanOverdue)
	assert.Nil(t, status.QuickScanSignatureVersion)
	assert.Nil(t, status.RebootRequired)
	assert.Nil(t, status.SmartAppControlState)
	assert.Nil(t, status.TamperProtectionSource)
	assert.Nil(t, DefenderTime(status.DeviceControlPoliciesLastUpdated))
	assert.Nil(t, DefenderTime(status.SmartAppControlExpiration))

	// Properties the platform does report keep their values, including a
	// reported false.
	assert.Equal(t, "4.18.1909.6", deref(t, status.AMProductVersion))
	assert.Equal(t, int64(2629), deref(t, DefenderAge(status.AntivirusSignatureAge)))
	assert.True(t, deref(t, status.AntivirusEnabled))
	assert.False(t, deref(t, status.IsTamperProtected))
	assert.Equal(t, int64(0), deref(t, status.ComputerState))
	assert.Nil(t, DefenderAge(status.FullScanAge))
}

// Measured: Windows 11 Pro 24H2 (26100.9711), Defender platform 4.18.25080.5,
// `Get-MpComputerStatus | ConvertTo-Json -Compress` run as administrator,
// 2026-12-06. Only ComputerID was replaced and the CIM wrappers removed. This
// platform reports every property MpComputerStatus models; each must decode to
// a value, and a reported false or 0 must stay false or 0.
func TestParseMpComputerStatus_CurrentPlatform(t *testing.T) {
	status, err := ParseMpComputerStatus(readFixture(t, "defender_computer_status_win11_24h2.json"))
	require.NoError(t, err)

	v := reflect.ValueOf(*status)
	for i := 0; i < v.NumField(); i++ {
		name := v.Type().Field(i).Name
		f := v.Field(i)
		if f.Kind() != reflect.Pointer {
			continue
		}
		// Defender reports this one as null on a host with no device-control
		// policy.
		if name == "DeviceControlDefaultEnforcement" {
			assert.True(t, f.IsNil(), name)
			continue
		}
		assert.False(t, f.IsNil(), "%s must decode from the current platform", name)
	}

	assert.True(t, deref(t, status.DefenderSignaturesOutOfDate))
	assert.Equal(t, "Normal", deref(t, status.AMRunningMode))
	assert.Equal(t, int64(524384), deref(t, status.ProductStatus))
	assert.False(t, deref(t, status.RebootRequired))
	assert.False(t, deref(t, status.FullScanOverdue))
	assert.Equal(t, "Eval", deref(t, status.SmartAppControlState))
	assert.Equal(t, "Signatures", deref(t, status.TamperProtectionSource))
	assert.Equal(t, "Disabled", deref(t, status.DeviceControlState))
	assert.Equal(t, int64(0), deref(t, DefenderAge(status.QuickScanAge)))
}

func TestParseMpPreference(t *testing.T) {
	data, err := os.ReadFile("testdata/defender_preference.json")
	require.NoError(t, err)

	pref, err := ParseMpPreference(data)
	require.NoError(t, err)

	// scan
	assert.Equal(t, int64(1), pref.ScanParameters)
	assert.True(t, pref.DisableEmailScanning)
	assert.False(t, pref.DisableArchiveScanning)

	// cloud
	assert.Equal(t, int64(2), pref.MAPSReporting)
	assert.Equal(t, int64(1), pref.SubmitSamplesConsent)
	assert.Equal(t, int64(2), pref.CloudBlockLevel)

	// threat actions
	assert.Equal(t, int64(2), pref.SevereThreatDefaultAction)

	// per-threat-ID overrides: large unsigned ids preserved as strings
	require.Len(t, pref.ThreatIDDefaultAction_Ids, 2)
	assert.Equal(t, "2147519003", pref.ThreatIDDefaultAction_Ids[0])
	require.Len(t, pref.ThreatIDDefaultAction_Actions, 2)
	assert.Equal(t, int64(6), pref.ThreatIDDefaultAction_Actions[0])

	// controlled folder access
	assert.Equal(t, int64(1), pref.EnableControlledFolderAccess)
	require.Len(t, pref.ControlledFolderAccessProtectedFolders, 1)

	// network protection
	assert.Equal(t, int64(1), pref.EnableNetworkProtection)
	assert.True(t, deref(t, pref.AllowNetworkProtectionOnWinServer))

	// exclusions: array form
	require.Len(t, pref.ExclusionPath, 2)
	assert.Equal(t, "C:\\Temp", pref.ExclusionPath[0])
	// exclusions: scalar form coerced into a single-element slice
	require.Len(t, pref.ExclusionExtension, 1)
	assert.Equal(t, ".log", pref.ExclusionExtension[0])
	// exclusions: null resolves to an empty slice
	assert.Empty(t, pref.ExclusionIpAddress)

	// ASR rules
	require.Len(t, pref.AttackSurfaceReductionRules_Ids, 2)
	assert.Equal(t, "56a863a9-875e-4185-98a7-b882c64b5ce5", pref.AttackSurfaceReductionRules_Ids[0])
	assert.Equal(t, int64(1), pref.AttackSurfaceReductionRules_Actions[0])
	assert.Equal(t,
		"Block abuse of exploited vulnerable signed drivers",
		AttackSurfaceReductionRuleNames[pref.AttackSurfaceReductionRules_Ids[0]],
	)

	// schedule time fields preserved as raw strings across PowerShell versions
	assert.Equal(t, "00:00:00", pref.ScanScheduleQuickScanTimeString())
	assert.NotEmpty(t, pref.ScanScheduleTimeString())

	// behavioral network blocks
	assert.Equal(t, int64(1), deref(t, pref.BruteForceProtectionConfiguredState))
	assert.Equal(t, int64(2), deref(t, pref.BruteForceProtectionAggressiveness))
	assert.Equal(t, int64(1), deref(t, pref.RemoteEncryptionProtectionConfiguredState))

	// local setting overrides
	require.NotNil(t, pref.LocalSettingOverrideSpynetReporting)
	assert.False(t, *pref.LocalSettingOverrideSpynetReporting)
	require.NotNil(t, pref.LocalSettingOverrideRealtimeMonitoring)
	assert.False(t, *pref.LocalSettingOverrideRealtimeMonitoring)

	// misc
	assert.Equal(t, int64(1), pref.PUAProtection)
	assert.True(t, pref.RandomizeScheduleTaskTimes)
	// the "RePorts" casing is matched via the explicit json tag
	require.NotNil(t, pref.DisableGenericReports)
	assert.True(t, *pref.DisableGenericReports)

	// preferences configured away from their defaults
	require.NotNil(t, pref.QuickScanIncludeExclusions)
	assert.Equal(t, int64(1), *pref.QuickScanIncludeExclusions)
	require.NotNil(t, pref.OobeEnableRtpAndSigUpdate)
	assert.True(t, *pref.OobeEnableRtpAndSigUpdate)
	require.NotNil(t, pref.ReportDynamicSignatureDroppedEvent)
	assert.True(t, *pref.ReportDynamicSignatureDroppedEvent)
	require.NotNil(t, pref.EnableConvertWarnToBlock)
	assert.True(t, *pref.EnableConvertWarnToBlock)
	require.NotNil(t, pref.HideExclusionsFromLocalUsers)
	assert.False(t, *pref.HideExclusionsFromLocalUsers)
}

// A Defender platform that predates a preference does not report it. It must
// decode to nil, so the field reads null rather than claiming the default.
func TestParseMpPreference_AbsentPreferencesAreNil(t *testing.T) {
	pref, err := ParseMpPreference([]byte(`{"ScanParameters":1}`))
	require.NoError(t, err)
	assert.Nil(t, pref.QuickScanIncludeExclusions)
	assert.Nil(t, pref.OobeEnableRtpAndSigUpdate)
	assert.Nil(t, pref.ReportDynamicSignatureDroppedEvent)
	assert.Nil(t, pref.EnableConvertWarnToBlock)
	assert.Nil(t, pref.HideExclusionsFromLocalUsers)
}

// Measured: Windows 10 Enterprise LTSC 2021 (19044.7850), stock Defender
// platform 4.18.1909.6, `Get-MpPreference | ConvertTo-Json -Compress -Depth 3`
// run as administrator, 2026-12-06. Only ComputerID was replaced and the CIM
// wrappers removed. The platform predates every preference below and does not
// report them; each must decode to nil, not to false or 0.
func TestParseMpPreference_StockLTSC2021Platform(t *testing.T) {
	pref, err := ParseMpPreference(readFixture(t, "defender_preference_win10ltsc2021.json"))
	require.NoError(t, err)

	assert.Nil(t, pref.ScanScheduleOffset)
	assert.Nil(t, pref.DisableCpuThrottleOnIdleScans)
	assert.Nil(t, pref.EnableFullScanOnBatteryPower)
	assert.Nil(t, pref.DefinitionUpdatesChannel)
	assert.Nil(t, pref.EngineUpdatesChannel)
	assert.Nil(t, pref.PlatformUpdatesChannel)
	assert.Nil(t, pref.MeteredConnectionUpdates)
	assert.Nil(t, pref.AllowNetworkProtectionOnWinServer)
	assert.Nil(t, pref.AllowNetworkProtectionDownLevel)
	assert.Nil(t, pref.AllowDatagramProcessingOnWinServer)
	assert.Nil(t, pref.EnableDnsSinkhole)
	assert.Nil(t, pref.BruteForceProtectionConfiguredState)
	assert.Nil(t, pref.BruteForceProtectionAggressiveness)
	assert.Nil(t, pref.BruteForceProtectionMaxBlockTime)
	assert.Nil(t, pref.RemoteEncryptionProtectionConfiguredState)
	assert.Nil(t, pref.RemoteEncryptionProtectionAggressiveness)
	assert.Nil(t, pref.RemoteEncryptionProtectionMaxBlockTime)

	// Preferences the platform does report still decode.
	assert.Equal(t, int64(2), pref.MAPSReporting)
	assert.True(t, pref.DisableEmailScanning)
	assert.Equal(t, "02:00:00", pref.ScanScheduleTimeString())
}

func TestParseMpThreats(t *testing.T) {
	data, err := os.ReadFile("testdata/defender_threats.json")
	require.NoError(t, err)

	threats, err := ParseMpThreats(data)
	require.NoError(t, err)
	require.Len(t, threats, 2)

	assert.Equal(t, int64(2147519003), threats[0].ThreatID)
	assert.Equal(t, "Virus:DOS/EICAR_Test_File", threats[0].ThreatName)
	assert.False(t, threats[0].IsActive)
	require.Len(t, threats[0].Resources, 1)

	assert.True(t, threats[1].IsActive)
	assert.True(t, threats[1].DidThreatExecute)
	require.Len(t, threats[1].Resources, 2)
}

func TestParseMpThreats_Single(t *testing.T) {
	// PowerShell emits a bare object when there is exactly one result.
	single := `{"ThreatID":2147519003,"ThreatName":"Virus:DOS/EICAR_Test_File","SeverityID":5,"IsActive":false,"Resources":"file:_C:\\eicar.com"}`
	threats, err := ParseMpThreats([]byte(single))
	require.NoError(t, err)
	require.Len(t, threats, 1)
	assert.Equal(t, int64(2147519003), threats[0].ThreatID)
	require.Len(t, threats[0].Resources, 1)
}

func TestParseMpThreats_Empty(t *testing.T) {
	threats, err := ParseMpThreats([]byte(""))
	require.NoError(t, err)
	assert.Empty(t, threats)
}

func TestIsDefenderUnavailable(t *testing.T) {
	assert.True(t, isDefenderUnavailable("The term 'Get-MpComputerStatus' is not recognized as the name of a cmdlet"))
	assert.True(t, isDefenderUnavailable("CommandNotFoundException"))
	assert.False(t, isDefenderUnavailable("Access is denied"))
}

// defenderUnavailable must work on non-English Windows. The localized "command
// not recognized" stderr text is not reliable, so the sentinel exit code set by
// the Get-Command guard is the primary, language-independent signal.
func TestDefenderUnavailable(t *testing.T) {
	t.Run("sentinel exit code, no stderr", func(t *testing.T) {
		// The Get-Command guard exits before emitting any (localized) text.
		assert.True(t, defenderUnavailable(defenderUnavailableExitCode, ""))
	})

	t.Run("sentinel exit code on a non-English host", func(t *testing.T) {
		// Worst case: fully localized prose with no English phrase and no cmdlet
		// token to fall back on. The heuristic alone cannot detect it, but the
		// sentinel exit code still flags it correctly.
		german := "Die Benennung wurde nicht als Name eines Cmdlets erkannt. Überprüfen Sie die Schreibweise des Namens."
		assert.False(t, isDefenderUnavailable(german), "heuristic cannot match fully localized text")
		assert.True(t, defenderUnavailable(defenderUnavailableExitCode, german))
	})

	t.Run("English stderr fallback without the sentinel", func(t *testing.T) {
		// Older path: a command-not-found surfaced via stderr on an English host.
		assert.True(t, defenderUnavailable(1, "The term 'Get-MpComputerStatus' is not recognized"))
	})

	t.Run("genuine error is not treated as unavailable", func(t *testing.T) {
		// A real failure (e.g. access denied) on a non-sentinel exit code must be
		// surfaced, not swallowed as "Defender not installed".
		assert.False(t, defenderUnavailable(1, "Zugriff verweigert"))
		assert.False(t, defenderUnavailable(1, "Access is denied"))
	})
}

// Every Defender script must carry the locale-independent availability guard so
// a missing cmdlet exits with the sentinel before any localized error text.
func TestDefenderScriptsHaveAvailabilityGuard(t *testing.T) {
	cases := map[string]struct {
		script string
		cmdlet string
	}{
		"computer status":  {defenderComputerStatusScript, "Get-MpComputerStatus"},
		"preferences":      {defenderPreferenceScript, "Get-MpPreference"},
		"threats":          {defenderThreatScript, "Get-MpThreat"},
		"threat detection": {defenderThreatDetectionScript, "Get-MpThreatDetection"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Contains(t, tc.script, "Get-Command "+tc.cmdlet, "guard must probe the cmdlet")
			assert.Contains(t, tc.script, "exit 200", "guard must exit with the sentinel code")
			// The pipeline itself is still present after the guard.
			assert.Contains(t, tc.script, tc.cmdlet+" | ConvertTo-Json")
		})
	}
}

func TestDefenderTime(t *testing.T) {
	t.Run("PowerShell 5.1 /Date(ms)/ form", func(t *testing.T) {
		ts := DefenderTime(`/Date(1705334400000)/`)
		require.NotNil(t, ts)
		assert.Equal(t, int64(1705334400), ts.Unix())
	})

	t.Run("ISO 8601 form", func(t *testing.T) {
		ts := DefenderTime("2026-03-01T08:30:00Z")
		require.NotNil(t, ts)
		assert.Equal(t, "2026-03-01T08:30:00Z", ts.UTC().Format(time.RFC3339))
	})

	// Get-MpComputerStatus on Windows 11 25H2 reports SmartAppControlExpiration
	// as a preformatted string. With no expiration set it reads
	// "(null) (1601-01-01T00:00:00Z)".
	t.Run("preformatted string with no expiration", func(t *testing.T) {
		assert.Nil(t, DefenderTime("(null) (1601-01-01T00:00:00Z)"))
	})

	t.Run("preformatted string with an expiration", func(t *testing.T) {
		ts := DefenderTime("134087040000000000 (2025-11-28T00:00:00Z)")
		require.NotNil(t, ts)
		assert.Equal(t, "2025-11-28T00:00:00Z", ts.UTC().Format(time.RFC3339))
	})

	t.Run("FILETIME epoch is unset", func(t *testing.T) {
		assert.Nil(t, DefenderTime("1601-01-01T00:00:00Z"))
		assert.Nil(t, DefenderTime(`/Date(-11644473600000)/`))
	})

	t.Run("empty and unparseable", func(t *testing.T) {
		assert.Nil(t, DefenderTime(""))
		assert.Nil(t, DefenderTime("(null)"))
		assert.Nil(t, DefenderTime("not a date"))
	})
}

func TestDefenderAge(t *testing.T) {
	// Get-MpComputerStatus reports FullScanAge and QuickScanAge as the UINT32
	// maximum on a host that has never completed a scan.
	assert.Nil(t, DefenderAge(ptr(int64(4294967295))))
	assert.Nil(t, DefenderAge(ptr(int64(-1))))
	// A platform that does not report the age at all.
	assert.Nil(t, DefenderAge(nil))

	for _, v := range []int64{0, 1, 392, 65535} {
		got := DefenderAge(ptr(v))
		require.NotNil(t, got, "age %d", v)
		assert.Equal(t, v, *got)
	}
}

func ptr[T any](v T) *T { return &v }

// deref fails the test when a field the fixture reports decoded to nil.
func deref[T any](t *testing.T, p *T) T {
	t.Helper()
	require.NotNil(t, p)
	return *p
}

// Get-MpPreference does not refuse a standard user. It answers with a
// placeholder sentence in place of each admin-only list, which used to be
// reported as the one exclusion on the host.
func TestDefenderListWithheld(t *testing.T) {
	// Measured: Windows Server 2025 de-DE, standard user, 2026-12-06. The text
	// is English on a German host. The array and scalar JSON shapes are
	// synthetic: flexStrings accepts both, and PowerShell emits either.
	data := []byte(`{
  "ExclusionPath": ["N/A: Must be an administrator to view exclusions"],
  "ExclusionExtension": "N/A: Must be an administrator to view exclusions",
  "ExclusionProcess": ["N/A: Must be an administrator to view exclusions"],
  "ExclusionIpAddress": ["N/A: Must be an administrator to view exclusions"],
  "ControlledFolderAccessAllowedApplications": ["N/A: Must be an administrator to view exclusions"],
  "ControlledFolderAccessProtectedFolders": null,
  "HideExclusionsFromLocalUsers": true
}`)
	pref, err := ParseMpPreference(data)
	require.NoError(t, err)
	assert.True(t, DefenderListWithheld(pref.ExclusionPath))
	assert.True(t, DefenderListWithheld(pref.ExclusionExtension))
	assert.True(t, DefenderListWithheld(pref.ExclusionProcess))
	assert.True(t, DefenderListWithheld(pref.ExclusionIpAddress))
	assert.True(t, DefenderListWithheld(pref.ControlledFolderAccessAllowedApplications))
	assert.False(t, DefenderListWithheld(pref.ControlledFolderAccessProtectedFolders))

	// Measured: the same host as administrator, with one test exclusion.
	assert.False(t, DefenderListWithheld([]string{`C:\mqlexcl-test`}))
	// Synthetic: no exclusions, and a real list that is not the placeholder.
	assert.False(t, DefenderListWithheld(nil))
	assert.False(t, DefenderListWithheld([]string{".tmp", ".log"}))
	assert.False(t, DefenderListWithheld([]string{`C:\N\A`}))
}
