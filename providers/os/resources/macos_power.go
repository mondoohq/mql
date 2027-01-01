// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

const (
	pmsetCurrentCmd = "pmset -g"
	pmsetCustomCmd  = "pmset -g custom"

	pmsetSourceAC      = "AC Power"
	pmsetSourceBattery = "Battery Power"
	pmsetSourceUPS     = "UPS Power"
)

// pmsetMultiWordKeys are the setting names pmset prints with spaces in them.
// Every other setting name is a single word.
var pmsetMultiWordKeys = []string{"Sleep On Power Button"}

// pmsetSettings holds the settings of one pmset section. raw is keyed by the
// setting name as pmset prints it, values by its lower-cased form, because
// pmset is not consistent about case (DestroyFVKeyOnStandby, womp).
type pmsetSettings struct {
	raw    map[string]string
	values map[string]string
}

type pmsetSource struct {
	name     string
	settings pmsetSettings
}

func newPmsetSettings() pmsetSettings {
	return pmsetSettings{raw: map[string]string{}, values: map[string]string{}}
}

func (p pmsetSettings) set(key, value string) {
	p.raw[key] = value
	p.values[strings.ToLower(key)] = value
}

func (p pmsetSettings) intVal(key string) *int64 {
	v, ok := p.values[key]
	if !ok {
		return nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

func (p pmsetSettings) boolVal(key string) *bool {
	n := p.intVal(key)
	if n == nil {
		return nil
	}
	b := *n != 0
	return &b
}

// lowPowerMode reads lowpowermode where the Mac reports it, otherwise derives
// it from powermode (0 automatic, 1 low power, 2 high power).
func (p pmsetSettings) lowPowerMode() *bool {
	if b := p.boolVal("lowpowermode"); b != nil {
		return b
	}
	mode := p.intVal("powermode")
	if mode == nil {
		return nil
	}
	b := *mode == 1
	return &b
}

func (p pmsetSettings) rawMap() map[string]any {
	out := make(map[string]any, len(p.raw))
	for k, v := range p.raw {
		out[k] = v
	}
	return out
}

// parsePmsetLine splits one indented settings line into name and value. pmset
// pads names to a column, but a name of 20 characters or more is followed by
// a single space, so the name is the first word unless it is one of the known
// multi-word names. A trailing note in parentheses, such as
// "(sleep prevented by powerd)", is dropped.
func parsePmsetLine(line string) (string, string, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", "", false
	}
	var key, rest string
	for _, k := range pmsetMultiWordKeys {
		if strings.HasPrefix(line, k+" ") || strings.HasPrefix(line, k+"\t") {
			key, rest = k, line[len(k):]
			break
		}
	}
	if key == "" {
		i := strings.IndexAny(line, " \t")
		if i < 0 {
			return "", "", false
		}
		key, rest = line[:i], line[i:]
	}
	rest = strings.TrimSpace(rest)
	if i := strings.Index(rest, " ("); i >= 0 {
		rest = strings.TrimSpace(rest[:i])
	}
	if rest == "" {
		return "", "", false
	}
	return key, rest, true
}

func isPmsetSettingLine(line string) bool {
	return strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
}

// parsePmsetCurrent reads the "System-wide power settings:" and "Currently in
// use:" sections of `pmset -g`. The second return is false when the output
// has no "Currently in use:" section.
func parsePmsetCurrent(out string) (pmsetSettings, bool) {
	settings := newPmsetSettings()
	found := false
	in := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if !isPmsetSettingLine(line) {
			header := strings.TrimSpace(line)
			isCurrent := header == "Currently in use:"
			in = isCurrent || header == "System-wide power settings:"
			found = found || isCurrent
			continue
		}
		if !in {
			continue
		}
		if k, v, ok := parsePmsetLine(line); ok {
			settings.set(k, v)
		}
	}
	return settings, found
}

// parsePmsetCustom reads `pmset -g custom`, which prints one unindented
// "<source>:" header per power source followed by its indented settings.
func parsePmsetCustom(out string) []pmsetSource {
	var sources []pmsetSource
	var cur *pmsetSource
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if !isPmsetSettingLine(line) {
			name := strings.TrimSpace(line)
			if !strings.HasSuffix(name, ":") {
				cur = nil
				continue
			}
			sources = append(sources, pmsetSource{name: strings.TrimSuffix(name, ":"), settings: newPmsetSettings()})
			cur = &sources[len(sources)-1]
			continue
		}
		if cur == nil {
			continue
		}
		if k, v, ok := parsePmsetLine(line); ok {
			cur.settings.set(k, v)
		}
	}
	return sources
}

type mqlMacosPowerInternal struct {
	lock    sync.Mutex
	fetched bool
	current pmsetSettings
}

func (m *mqlMacosPower) id() (string, error) {
	return "macos.power", nil
}

func runPmset(runtime *plugin.Runtime, command string) (string, error) {
	res, err := NewResource(runtime, "command", map[string]*llx.RawData{
		"command": llx.StringData(command),
	})
	if err != nil {
		return "", err
	}
	cmd := res.(*mqlCommand)
	run, err := commandResult(cmd)
	if err != nil {
		return "", fmt.Errorf("cannot run `%s`: %w", command, err)
	}
	if run.exitcode != 0 {
		return "", fmt.Errorf("`%s` failed with exit code %d: %s", command, run.exitcode, strings.TrimSpace(run.stderr))
	}
	return run.stdout, nil
}

func (m *mqlMacosPower) currentSettings() (pmsetSettings, error) {
	m.lock.Lock()
	defer m.lock.Unlock()
	if m.fetched {
		return m.current, nil
	}
	out, err := runPmset(m.MqlRuntime, pmsetCurrentCmd)
	if err != nil {
		return pmsetSettings{}, err
	}
	settings, ok := parsePmsetCurrent(out)
	if !ok {
		return pmsetSettings{}, errors.New("`pmset -g` reported no settings in use")
	}
	m.current = settings
	m.fetched = true
	return m.current, nil
}

func (m *mqlMacosPower) currentBool(field *plugin.TValue[bool], key string) (bool, error) {
	s, err := m.currentSettings()
	if err != nil {
		return false, err
	}
	var v *bool
	if key == "lowpowermode" {
		v = s.lowPowerMode()
	} else {
		v = s.boolVal(key)
	}
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *v, nil
}

func (m *mqlMacosPower) currentInt(field *plugin.TValue[int64], key string) (int64, error) {
	s, err := m.currentSettings()
	if err != nil {
		return 0, err
	}
	v := s.intVal(key)
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *v, nil
}

func (m *mqlMacosPower) sleep() (int64, error) { return m.currentInt(&m.Sleep, "sleep") }
func (m *mqlMacosPower) displaySleep() (int64, error) {
	return m.currentInt(&m.DisplaySleep, "displaysleep")
}
func (m *mqlMacosPower) diskSleep() (int64, error) { return m.currentInt(&m.DiskSleep, "disksleep") }
func (m *mqlMacosPower) powerNap() (bool, error)   { return m.currentBool(&m.PowerNap, "powernap") }
func (m *mqlMacosPower) wakeOnNetworkAccess() (bool, error) {
	return m.currentBool(&m.WakeOnNetworkAccess, "womp")
}
func (m *mqlMacosPower) standby() (bool, error) { return m.currentBool(&m.Standby, "standby") }
func (m *mqlMacosPower) standbyDelayLow() (int64, error) {
	return m.currentInt(&m.StandbyDelayLow, "standbydelaylow")
}
func (m *mqlMacosPower) standbyDelayHigh() (int64, error) {
	return m.currentInt(&m.StandbyDelayHigh, "standbydelayhigh")
}
func (m *mqlMacosPower) highStandbyThreshold() (int64, error) {
	return m.currentInt(&m.HighStandbyThreshold, "highstandbythreshold")
}
func (m *mqlMacosPower) hibernateMode() (int64, error) {
	return m.currentInt(&m.HibernateMode, "hibernatemode")
}
func (m *mqlMacosPower) destroyFileVaultKeyOnStandby() (bool, error) {
	return m.currentBool(&m.DestroyFileVaultKeyOnStandby, "destroyfvkeyonstandby")
}
func (m *mqlMacosPower) autoPowerOff() (bool, error) {
	return m.currentBool(&m.AutoPowerOff, "autopoweroff")
}
func (m *mqlMacosPower) autoPowerOffDelay() (int64, error) {
	return m.currentInt(&m.AutoPowerOffDelay, "autopoweroffdelay")
}
func (m *mqlMacosPower) tcpKeepAlive() (bool, error) {
	return m.currentBool(&m.TcpKeepAlive, "tcpkeepalive")
}
func (m *mqlMacosPower) lowPowerMode() (bool, error) {
	return m.currentBool(&m.LowPowerMode, "lowpowermode")
}
func (m *mqlMacosPower) powerMode() (int64, error) { return m.currentInt(&m.PowerMode, "powermode") }
func (m *mqlMacosPower) autoRestart() (bool, error) {
	return m.currentBool(&m.AutoRestart, "autorestart")
}
func (m *mqlMacosPower) ttysKeepAwake() (bool, error) {
	return m.currentBool(&m.TtysKeepAwake, "ttyskeepawake")
}
func (m *mqlMacosPower) lidWake() (bool, error) { return m.currentBool(&m.LidWake, "lidwake") }
func (m *mqlMacosPower) acWake() (bool, error)  { return m.currentBool(&m.AcWake, "acwake") }
func (m *mqlMacosPower) proximityWake() (bool, error) {
	return m.currentBool(&m.ProximityWake, "proximitywake")
}
func (m *mqlMacosPower) sleepOnPowerButton() (bool, error) {
	return m.currentBool(&m.SleepOnPowerButton, "sleep on power button")
}

func (m *mqlMacosPower) settings() (map[string]any, error) {
	s, err := m.currentSettings()
	if err != nil {
		return nil, err
	}
	return s.rawMap(), nil
}

func (m *mqlMacosPower) sources() ([]any, error) {
	out, err := runPmset(m.MqlRuntime, pmsetCustomCmd)
	if err != nil {
		return nil, err
	}
	parsed := parsePmsetCustom(out)
	res := make([]any, 0, len(parsed))
	for _, src := range parsed {
		r, err := CreateResource(m.MqlRuntime, "macos.power.source", powerSourceArgs(src))
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func powerSourceArgs(src pmsetSource) map[string]*llx.RawData {
	s := src.settings
	return map[string]*llx.RawData{
		"__id":                 llx.StringData("macos.power.source/" + src.name),
		"name":                 llx.StringData(src.name),
		"sleep":                llx.IntDataPtr(s.intVal("sleep")),
		"displaySleep":         llx.IntDataPtr(s.intVal("displaysleep")),
		"diskSleep":            llx.IntDataPtr(s.intVal("disksleep")),
		"powerNap":             llx.BoolDataPtr(s.boolVal("powernap")),
		"wakeOnNetworkAccess":  llx.BoolDataPtr(s.boolVal("womp")),
		"standby":              llx.BoolDataPtr(s.boolVal("standby")),
		"standbyDelayLow":      llx.IntDataPtr(s.intVal("standbydelaylow")),
		"standbyDelayHigh":     llx.IntDataPtr(s.intVal("standbydelayhigh")),
		"highStandbyThreshold": llx.IntDataPtr(s.intVal("highstandbythreshold")),
		"hibernateMode":        llx.IntDataPtr(s.intVal("hibernatemode")),
		"autoPowerOff":         llx.BoolDataPtr(s.boolVal("autopoweroff")),
		"autoPowerOffDelay":    llx.IntDataPtr(s.intVal("autopoweroffdelay")),
		"tcpKeepAlive":         llx.BoolDataPtr(s.boolVal("tcpkeepalive")),
		"lowPowerMode":         llx.BoolDataPtr(s.lowPowerMode()),
		"powerMode":            llx.IntDataPtr(s.intVal("powermode")),
		"autoRestart":          llx.BoolDataPtr(s.boolVal("autorestart")),
		"ttysKeepAwake":        llx.BoolDataPtr(s.boolVal("ttyskeepawake")),
		"lidWake":              llx.BoolDataPtr(s.boolVal("lidwake")),
		"acWake":               llx.BoolDataPtr(s.boolVal("acwake")),
		"proximityWake":        llx.BoolDataPtr(s.boolVal("proximitywake")),
		"sleepOnPowerButton":   llx.BoolDataPtr(s.boolVal("sleep on power button")),
		"haltLevel":            llx.IntDataPtr(s.intVal("haltlevel")),
		"haltAfter":            llx.IntDataPtr(s.intVal("haltafter")),
		"haltRemain":           llx.IntDataPtr(s.intVal("haltremain")),
		"settings":             llx.MapData(s.rawMap(), types.String),
	}
}

func (m *mqlMacosPower) source(field *plugin.TValue[*mqlMacosPowerSource], name string) (*mqlMacosPowerSource, error) {
	list := m.GetSources()
	if list.Error != nil {
		return nil, list.Error
	}
	for _, r := range list.Data {
		src := r.(*mqlMacosPowerSource)
		if src.Name.Data == name {
			return src, nil
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (m *mqlMacosPower) acPower() (*mqlMacosPowerSource, error) {
	return m.source(&m.AcPower, pmsetSourceAC)
}

func (m *mqlMacosPower) batteryPower() (*mqlMacosPowerSource, error) {
	return m.source(&m.BatteryPower, pmsetSourceBattery)
}

func (m *mqlMacosPower) upsPower() (*mqlMacosPowerSource, error) {
	return m.source(&m.UpsPower, pmsetSourceUPS)
}
