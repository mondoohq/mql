// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package date

import (
	"errors"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// `w32tm /query /status` on a domain member synchronized to a domain controller.
const w32tmDomainMember = `Leap Indicator: 0(no warning)
Stratum: 4 (secondary reference - syncd by (S)NTP)
Precision: -23 (119.209ns per tick)
Root Delay: 0.0312500s
Root Dispersion: 7.8327898s
ReferenceId: 0xC0000204 (source IP:  192.0.2.4)
Last Successful Sync Time: 10/9/2026 8:12:45 PM
Source: dc01.corp.example.com
Poll Interval: 10 (1024s)
`

// A workgroup machine on the default server. The source carries its flags.
const w32tmWorkgroup = `Leap Indicator: 0(no warning)
Stratum: 3 (secondary reference - syncd by (S)NTP)
Precision: -23 (119.209ns per tick)
Root Delay: 0.0410767s
Root Dispersion: 7.7766471s
ReferenceId: 0xC6336414 (source IP:  198.51.100.20)
Last Successful Sync Time: 10/9/2026 7:58:02 PM
Source: time.windows.com,0x9
Poll Interval: 10 (1024s)
`

// The same status with German labels (an illustrative translation): w32tm
// localizes the labels and the date, not the values that are read.
const w32tmWorkgroupGerman = `Sprungindikator: 0(keine Warnung)
Stratum: 3 (Sekundärreferenz - synchr. über (S)NTP)
Präzision: -23 (119.209ns pro Tick)
Stammverzögerung: 0.0410767s
Stammabweichung: 7.7766471s
Referenz-ID: 0xC6336414 (Quell-IP:  198.51.100.20)
Letzte erfolgr. Synchronisierungszeit: 09.10.2026 19:58:02
Quelle: time.windows.com,0x9
Abrufintervall: 10 (1024s)
`

// Never synchronized: the source is the local CMOS clock.
const w32tmLocalCMOS = `Leap Indicator: 3(not synchronized)
Stratum: 0 (unspecified)
Precision: -23 (119.209ns per tick)
Root Delay: 0.0000000s
Root Dispersion: 0.0000000s
ReferenceId: 0x00000000 (unspecified)
Last Successful Sync Time: unspecified
Source: Local CMOS Clock
Poll Interval: 10 (1024s)
`

// Time service running with no time provider: the free-running clock
// reports stratum 1 and no warning, but its reference is LOCL.
const w32tmFreeRunning = `Leap Indicator: 0(no warning)
Stratum: 1 (primary reference - syncd by radio clock)
Precision: -23 (119.209ns per tick)
Root Delay: 0.0000000s
Root Dispersion: 10.0000000s
ReferenceId: 0x4C4F434C (source name:  "LOCL")
Last Successful Sync Time: 10/9/2026 8:01:13 PM
Source: Free-running System Clock
Poll Interval: 6 (64s)
`

// A Hyper-V guest synchronized through the integration services.
const w32tmHyperV = `Leap Indicator: 0(no warning)
Stratum: 2 (secondary reference - syncd by (S)NTP)
Precision: -23 (119.209ns per tick)
Root Delay: 0.0000000s
Root Dispersion: 10.0000000s
ReferenceId: 0x564D5450 (source name:  "VMTP")
Last Successful Sync Time: 10/9/2026 8:05:30 PM
Source: VM IC Time Synchronization Provider
Poll Interval: 6 (64s)
`

const w32tmNotStarted = `The following error occurred: The service has not been started. (0x80070426)`

func TestParseW32tm(t *testing.T) {
	tests := []struct {
		name       string
		status     string
		source     string
		wantSynced *bool
		wantSource *string
	}{
		{"domain member", w32tmDomainMember, "dc01.corp.example.com\n", new(true), new("dc01.corp.example.com")},
		{"workgroup, flags trimmed", w32tmWorkgroup, "time.windows.com,0x9\n", new(true), new("time.windows.com")},
		{"German labels", w32tmWorkgroupGerman, "time.windows.com,0x9\n", new(true), new("time.windows.com")},
		{"Hyper-V guest", w32tmHyperV, "VM IC Time Synchronization Provider\n", new(true), new("VM IC Time Synchronization Provider")},
		{"local CMOS clock", w32tmLocalCMOS, "Local CMOS Clock\n", new(false), nil},
		{"free-running clock", w32tmFreeRunning, "Free-running System Clock\n", new(false), nil},
		{"service not started", w32tmNotStarted, w32tmNotStarted, new(false), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseW32tm(tt.status, tt.source)
			require.NoError(t, err)
			assert.Equal(t, tt.wantSynced, got.Synchronized)
			assert.Equal(t, tt.wantSource, got.Source)
		})
	}
}

// w32tm as a standard user, in the system's language. The JSON is what the
// Windows Time query of WindowsTimeSync returned through mql's powershell
// resource; the accented and Japanese characters arrive as U+FFFD because
// w32tm writes the legacy code page, which leaves the HRESULT as the only
// readable part.
//
// Measured: Windows 11 and Windows 10 22H2 (19045), fr-CA, 2026-12-06.
const w32tmDeniedFrench = "L'erreur suivante s'est produite\ufffd: Acc\ufffds refus\ufffd. (0x80070005)"

// Measured: Windows Server 2016 (14393), ja-JP, 2026-12-06.
const w32tmDeniedJapanese = "\ufffd\ufffd\ufffd\u0303G\ufffd\ufffd\ufffd[\ufffd\ufffd\ufffd\ufffd\ufffd\ufffd\ufffd\ufffd\ufffd\u0702\ufffd\ufffd\ufffd\ufffdB \ufffdA\ufffdN\ufffdZ\ufffdX\ufffd\ufffd\ufffd\ufffd\ufffd\u06c2\ufffd\ufffd\ufffd\u0702\ufffd\ufffd\ufffd\ufffdB (0x80070005)"

// Measured: Windows Server 2025 (26100), en-US, 2026-12-06.
const w32tmDeniedEnglish = "The following error occurred: Access is denied. (0x80070005)"

func TestParseW32tmAccessDenied(t *testing.T) {
	for name, out := range map[string]string{
		"French":   w32tmDeniedFrench,
		"Japanese": w32tmDeniedJapanese,
		"English":  w32tmDeniedEnglish,
	} {
		t.Run(name, func(t *testing.T) {
			withStructuredErrors(t, true)
			got, err := parseW32tm(out, out)
			require.Error(t, err)
			assert.Nil(t, got)
			assert.True(t, errors.Is(err, llx.ErrForbidden), "error kind: %v", llx.KindOf(err))
			assert.Contains(t, err.Error(), "0x80070005")
		})
		t.Run(name+", structured errors off", func(t *testing.T) {
			// v13 reported both fields as null.
			withStructuredErrors(t, false)
			got, err := parseW32tm(out, out)
			require.NoError(t, err)
			assert.Nil(t, got.Synchronized)
			assert.Nil(t, got.Source)
		})
	}
}

func TestParseW32tmUnrecognized(t *testing.T) {
	tests := []struct {
		name   string
		status string
	}{
		// Synthetic: the RPC server is unavailable (0x800706BA); no target showed this.
		{"other HRESULT", "The following error occurred: The RPC server is unavailable. (0x800706BA)"},
		// Synthetic: w32tm missing from the PATH; no target showed this.
		{"not a status", "w32tm : The term 'w32tm' is not recognized as the name of a cmdlet"},
		// Synthetic: empty output; no target showed this.
		{"no output", ""},
		// Synthetic: status cut short before the reference ID; no target showed this.
		{"status without reference ID", "Leap Indicator: 0(no warning)\nStratum: 3 (secondary reference - syncd by (S)NTP)\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Not a refusal, so an error with structured errors off as well.
			withStructuredErrors(t, false)
			got, err := parseW32tm(tt.status, tt.status)
			require.Error(t, err)
			assert.Nil(t, got)
			assert.False(t, errors.Is(err, llx.ErrForbidden))
		})
	}
}

func withStructuredErrors(t *testing.T, on bool) {
	t.Helper()
	// ReadFeatures ignores an empty list, so "off" is a list without the flag.
	off := []byte(mql.Features{byte(mql.ResourceContext)})
	t.Cleanup(func() { plugin.ReadFeatures(off) })
	if on {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	} else {
		plugin.ReadFeatures(off)
	}
}

func TestParseW32tmCRLF(t *testing.T) {
	got, err := parseW32tm(strings.ReplaceAll(w32tmWorkgroup, "\n", "\r\n"), "time.windows.com,0x9\r\n")
	require.NoError(t, err)
	require.NotNil(t, got.Synchronized)
	assert.True(t, *got.Synchronized)
	assert.Equal(t, new("time.windows.com"), got.Source)
}

func TestParseChronycTracking(t *testing.T) {
	tests := []struct {
		name       string
		stdout     string
		wantSynced *bool
		wantSource *string
	}{
		{
			name:       "synchronized to a server",
			stdout:     "C0000201,192.0.2.1,3,1760040765.402166235,-0.000004012,-0.000001789,0.000021553,-7.462,-0.001,0.026,0.000474853,0.000140421,1024.4,Normal\n",
			wantSynced: new(true),
			wantSource: new("192.0.2.1"),
		},
		{
			name:       "synchronized to a reference clock",
			stdout:     "50484330,PHC0,1,1760040765.402166235,0.000000012,0.000000004,0.000000031,-2.104,0.000,0.003,0.000000001,0.000010210,8.0,Normal\n",
			wantSynced: new(true),
			wantSource: new("PHC0"),
		},
		{
			name:       "not synchronized",
			stdout:     "00000000,,0,0.000000000,0.000000000,0.000000000,0.000000000,0.000,0.000,0.000,1.000000000,1.000000000,0.0,Not synchronised\n",
			wantSynced: new(false),
		},
		{
			name:   "daemon not reachable",
			stdout: "506 Cannot talk to daemon\n",
		},
		{
			name:   "unknown leap status",
			stdout: "C0000201,192.0.2.1,3,1760040765.402166235,-0.000004012,-0.000001789,0.000021553,-7.462,-0.001,0.026,0.000474853,0.000140421,1024.4,Something\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ParseChronycTracking(tt.stdout)
			assert.Equal(t, tt.wantSynced, got.Synchronized)
			assert.Equal(t, tt.wantSource, got.Source)
		})
	}
}

func TestMacOSTimeSource(t *testing.T) {
	t.Run("default server", func(t *testing.T) {
		fs := afero.NewMemMapFs()
		// /etc/ntp.conf as macOS 15 writes it
		require.NoError(t, afero.WriteFile(fs, "/etc/ntp.conf", []byte("server time.apple.com\n"), 0o644))
		assert.Equal(t, new("time.apple.com"), MacOSTimeSource(fs))
	})

	t.Run("custom server after comments", func(t *testing.T) {
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/etc/ntp.conf", []byte("# set in System Settings\n\nserver ntp.corp.example.com iburst\nserver time.apple.com\n"), 0o644))
		assert.Equal(t, new("ntp.corp.example.com"), MacOSTimeSource(fs))
	})

	t.Run("no file", func(t *testing.T) {
		assert.Nil(t, MacOSTimeSource(afero.NewMemMapFs()))
	})

	t.Run("no server", func(t *testing.T) {
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/etc/ntp.conf", []byte("# nothing\ndriftfile /var/db/ntp.drift\n"), 0o644))
		assert.Nil(t, MacOSTimeSource(fs))
	})
}

func TestWindowsTimeSource(t *testing.T) {
	got := windowsTimeSource("time.windows.com,0x9\r\n")
	require.NotNil(t, got)
	assert.Equal(t, "time.windows.com", *got)

	for _, in := range []string{"", " ", "time.windows.com\rother", "time.windows.com\nother", "a\r\nb,0x9"} {
		assert.Nil(t, windowsTimeSource(in), "%q", in)
	}
}
