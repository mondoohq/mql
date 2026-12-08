// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Measured: MacBook Pro Mac16,8 (Apple M4 Pro), macOS 27.2.1 (26B131),
// 2026-12-07, `pmset -g` on AC power.
const pmsetCurrentAppleSilicon = `System-wide power settings:
Currently in use:
 standby              1
 Sleep On Power Button 1
 hibernatefile        /var/vm/sleepimage
 powernap             0
 networkoversleep     0
 disksleep            10
 sleep                1 (sleep prevented by firefox, caffeinate, sharingd, coreaudiod, powerd)
 hibernatemode        3
 ttyskeepawake        1
 displaysleep         10
 tcpkeepalive         1
 powermode            2
 womp                 1
`

// Measured: same Mac, same date, `pmset -g custom`.
const pmsetCustomAppleSilicon = `Battery Power:
 Sleep On Power Button 1
 powermode            1
 standby              1
 ttyskeepawake        1
 hibernatemode        3
 powernap             0
 hibernatefile        /var/vm/sleepimage
 displaysleep         10
 womp                 0
 networkoversleep     0
 sleep                1
 lessbright           1
 tcpkeepalive         1
 disksleep            10
AC Power:
 Sleep On Power Button 1
 powermode            2
 standby              1
 ttyskeepawake        1
 hibernatemode        3
 powernap             0
 hibernatefile        /var/vm/sleepimage
 displaysleep         10
 womp                 1
 networkoversleep     0
 sleep                1
 tcpkeepalive         1
 disksleep            10
`

// Synthetic: Intel MacBook Pro settings as the pmset man page documents them
// (standby delays, autopoweroff, lowpowermode, DestroyFVKeyOnStandby in
// pmset's own mixed case); no measured target showed these.
const pmsetCurrentIntel = `System-wide power settings:
 DestroyFVKeyOnStandby		1
Currently in use:
 standbydelaylow      10800
 standby              1
 halfdim              1
 hibernatefile        /var/vm/sleepimage
 proximitywake        0
 powernap             1
 gpuswitch            2
 disksleep            10
 standbydelayhigh     86400
 sleep                0 (sleep prevented by coreaudiod)
 autopoweroffdelay    259200
 hibernatemode        25
 autopoweroff         1
 ttyskeepawake        1
 displaysleep         2 (display sleep prevented by coreaudiod)
 highstandbythreshold 50
 acwake               0
 lidwake              1
 lowpowermode         0
 tcpkeepalive         1
`

// Synthetic: Intel desktop with a UPS attached, as the pmset man page
// documents the UPS settings; no measured target had a UPS.
const pmsetCustomDesktopUPS = `AC Power:
 Sleep On Power Button 1
 autorestart          1
 standby              0
 womp                 1
 hibernatemode        0
 powernap             1
 sleep                0
 tcpkeepalive         1
 disksleep            10
 displaysleep         15
UPS Power:
 Sleep On Power Button 1
 autorestart          0
 haltlevel            50
 haltafter            -1
 haltremain           5
 womp                 0
 sleep                10
`

func TestParsePmsetCurrent_AppleSilicon(t *testing.T) {
	s, ok := parsePmsetCurrent(pmsetCurrentAppleSilicon)
	require.True(t, ok)

	assert.Equal(t, int64(1), *s.intVal("sleep"), "trailing note is dropped")
	assert.Equal(t, int64(10), *s.intVal("displaysleep"))
	assert.Equal(t, int64(10), *s.intVal("disksleep"))
	assert.Equal(t, int64(3), *s.intVal("hibernatemode"))
	assert.Equal(t, int64(2), *s.intVal("powermode"))
	assert.False(t, *s.boolVal("powernap"))
	assert.True(t, *s.boolVal("womp"))
	assert.True(t, *s.boolVal("standby"))
	assert.True(t, *s.boolVal("tcpkeepalive"))
	assert.True(t, *s.boolVal("ttyskeepawake"))
	assert.True(t, *s.boolVal("sleep on power button"))
	assert.False(t, *s.lowPowerMode(), "powermode 2 is high power, not low power")

	// Intel-only settings are absent on Apple silicon: null, not false or 0.
	assert.Nil(t, s.intVal("standbydelaylow"))
	assert.Nil(t, s.intVal("standbydelayhigh"))
	assert.Nil(t, s.boolVal("autopoweroff"))
	assert.Nil(t, s.boolVal("destroyfvkeyonstandby"))
	assert.Nil(t, s.boolVal("lidwake"))

	assert.Equal(t, "1", s.raw["Sleep On Power Button"])
	assert.Equal(t, "/var/vm/sleepimage", s.raw["hibernatefile"])
	assert.Equal(t, "1", s.raw["sleep"])
	assert.Len(t, s.raw, 13)
}

// Measured: the same Mac, `pmset -g` run inside a sandbox that denies it the
// power management daemon: only the header line is printed.
func TestParsePmsetCurrent_NoSection(t *testing.T) {
	_, ok := parsePmsetCurrent("System-wide power settings:\n")
	assert.False(t, ok)

	_, ok = parsePmsetCurrent("")
	assert.False(t, ok)
}

func TestParsePmsetCurrent_Intel(t *testing.T) {
	s, ok := parsePmsetCurrent(pmsetCurrentIntel)
	require.True(t, ok)

	assert.Equal(t, int64(10800), *s.intVal("standbydelaylow"))
	assert.Equal(t, int64(86400), *s.intVal("standbydelayhigh"))
	assert.Equal(t, int64(50), *s.intVal("highstandbythreshold"), "20-character name followed by a single space")
	assert.Equal(t, int64(25), *s.intVal("hibernatemode"))
	assert.Equal(t, int64(259200), *s.intVal("autopoweroffdelay"))
	assert.Equal(t, int64(0), *s.intVal("sleep"))
	assert.Equal(t, int64(2), *s.intVal("displaysleep"))
	assert.True(t, *s.boolVal("autopoweroff"))
	assert.True(t, *s.boolVal("powernap"))
	assert.True(t, *s.boolVal("lidwake"))
	assert.False(t, *s.boolVal("acwake"))
	assert.False(t, *s.boolVal("proximitywake"))
	assert.True(t, *s.boolVal("destroyfvkeyonstandby"), "system-wide setting, mixed-case name matched case-insensitively")
	assert.False(t, *s.lowPowerMode())
	assert.Nil(t, s.intVal("powermode"))
	// womp is not printed on this model: null.
	assert.Nil(t, s.boolVal("womp"))
	assert.Equal(t, "1", s.raw["DestroyFVKeyOnStandby"])
}

func TestParsePmsetCustom_AppleSilicon(t *testing.T) {
	sources := parsePmsetCustom(pmsetCustomAppleSilicon)
	require.Len(t, sources, 2)

	battery, ac := sources[0], sources[1]
	assert.Equal(t, pmsetSourceBattery, battery.name)
	assert.Equal(t, pmsetSourceAC, ac.name)

	assert.False(t, *battery.settings.boolVal("womp"))
	assert.True(t, *ac.settings.boolVal("womp"))
	assert.True(t, *battery.settings.lowPowerMode(), "powermode 1 is low power")
	assert.False(t, *ac.settings.lowPowerMode())
	assert.Equal(t, "1", battery.settings.raw["lessbright"])
	_, ok := ac.settings.raw["lessbright"]
	assert.False(t, ok)
	assert.Len(t, battery.settings.raw, 14)
	assert.Len(t, ac.settings.raw, 13)
}

func TestParsePmsetCustom_DesktopUPS(t *testing.T) {
	sources := parsePmsetCustom(pmsetCustomDesktopUPS)
	require.Len(t, sources, 2)

	ac, ups := sources[0], sources[1]
	assert.Equal(t, pmsetSourceAC, ac.name)
	assert.Equal(t, pmsetSourceUPS, ups.name)

	assert.True(t, *ac.settings.boolVal("autorestart"))
	assert.Equal(t, int64(0), *ac.settings.intVal("hibernatemode"))
	assert.Nil(t, ac.settings.intVal("haltlevel"))

	assert.Equal(t, int64(50), *ups.settings.intVal("haltlevel"))
	assert.Equal(t, int64(-1), *ups.settings.intVal("haltafter"))
	assert.Equal(t, int64(5), *ups.settings.intVal("haltremain"))
	assert.False(t, *ups.settings.boolVal("womp"))
	assert.Equal(t, int64(10), *ups.settings.intVal("sleep"))
}

func TestParsePmsetLine(t *testing.T) {
	tests := []struct {
		line, key, value string
		ok               bool
	}{
		{" womp                 1", "womp", "1", true},
		{" Sleep On Power Button 1", "Sleep On Power Button", "1", true},
		{" highstandbythreshold 50", "highstandbythreshold", "50", true},
		{"\tDestroyFVKeyOnStandby\t\t1", "DestroyFVKeyOnStandby", "1", true},
		{" sleep                1 (sleep prevented by powerd)", "sleep", "1", true},
		{" hibernatefile        /var/vm/sleepimage", "hibernatefile", "/var/vm/sleepimage", true},
		// Synthetic: a name without a value is skipped.
		{" womp", "", "", false},
		{"   ", "", "", false},
	}
	for _, tt := range tests {
		k, v, ok := parsePmsetLine(tt.line)
		assert.Equal(t, tt.ok, ok, tt.line)
		assert.Equal(t, tt.key, k, tt.line)
		assert.Equal(t, tt.value, v, tt.line)
	}
}

// Synthetic: values pmset does not print as integers read as null.
func TestPmsetSettingsNonNumeric(t *testing.T) {
	s := newPmsetSettings()
	s.set("hibernatefile", "/var/vm/sleepimage")
	s.set("womp", "on")
	assert.Nil(t, s.intVal("hibernatefile"))
	assert.Nil(t, s.boolVal("womp"))
	assert.Nil(t, s.lowPowerMode())
}

func TestPowerSourceArgs(t *testing.T) {
	sources := parsePmsetCustom(pmsetCustomAppleSilicon)
	require.Len(t, sources, 2)
	battery := powerSourceArgs(sources[0])
	ac := powerSourceArgs(sources[1])

	assert.NotEqual(t, battery["__id"].Value, ac["__id"].Value)
	assert.Equal(t, "AC Power", ac["name"].Value)
	assert.Equal(t, true, ac["wakeOnNetworkAccess"].Value)
	assert.Equal(t, false, battery["wakeOnNetworkAccess"].Value)
	assert.Equal(t, false, ac["powerNap"].Value)
	assert.Equal(t, true, ac["sleepOnPowerButton"].Value)
	assert.Equal(t, int64(10), ac["displaySleep"].Value)
	assert.Equal(t, int64(3), ac["hibernateMode"].Value)
	assert.Equal(t, true, battery["lowPowerMode"].Value)
	assert.Equal(t, int64(1), battery["powerMode"].Value)

	for _, field := range []string{"standbyDelayLow", "standbyDelayHigh", "autoPowerOff", "lidWake", "haltLevel"} {
		assert.Equal(t, llx.NilData, ac[field], field)
	}

	ups := powerSourceArgs(parsePmsetCustom(pmsetCustomDesktopUPS)[1])
	assert.Equal(t, int64(50), ups["haltLevel"].Value)
	assert.Equal(t, int64(-1), ups["haltAfter"].Value)
	assert.Equal(t, int64(5), ups["haltRemain"].Value)
	assert.Equal(t, false, ups["autoRestart"].Value)
}
