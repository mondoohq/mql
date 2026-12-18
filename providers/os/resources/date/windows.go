// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package date

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/powershell"
)

type windowsDateResult struct {
	DateTime  string `json:"DateTime"`
	Timezone  string `json:"Timezone"`
	UtcOffset *int64 `json:"UtcOffset"`
}

// PowerShell command that returns the current UTC time, the system time zone
// ID, and the zone's offset from UTC in seconds at this moment (DST included).
// The time is formatted with the invariant culture, since a custom format's
// ':' is otherwise the current culture's time separator.
const windowsDateCmd = `$tz=[System.TimeZoneInfo]::Local;@{DateTime=(Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ',[System.Globalization.CultureInfo]::InvariantCulture);Timezone=$tz.Id;UtcOffset=[int64]$tz.GetUtcOffset([DateTime]::UtcNow).TotalSeconds} | ConvertTo-Json`

type Windows struct {
	conn shared.Connection
}

func (w *Windows) Name() string {
	return "Windows Date"
}

func (w *Windows) Get() (*Result, error) {
	if !w.conn.Capabilities().Has(shared.Capability_RunCommand) {
		return &Result{Timezone: "UTC"}, nil
	}

	if shared.WindowsNative(w.conn) {
		done := shared.NativeCall("date")
		res, err := w.nativeGet()
		done(err)
		if err == nil {
			return res, nil
		}
		shared.NativeFallback("date", err)
		log.Debug().Err(err).Msg("could not read the time zone natively, falling back to PowerShell")
	}
	return w.powershellGet()
}

// windowsZone is the system time zone as GetDynamicTimeZoneInformation
// reports it. The biases are in minutes west of UTC.
type windowsZone struct {
	id string
	// period is the TIME_ZONE_ID_* the call returned: which of the two
	// biases applies now.
	period                           uint32
	bias, standardBias, daylightBias int32
}

const (
	timeZoneIDStandard = 1
	timeZoneIDDaylight = 2
)

// utcOffset returns the offset from UTC in effect now, in seconds east.
func (z *windowsZone) utcOffset() int64 {
	bias := z.bias
	switch z.period {
	case timeZoneIDStandard:
		bias += z.standardBias
	case timeZoneIDDaylight:
		bias += z.daylightBias
	}
	return -int64(bias) * 60
}

func (w *Windows) nativeGet() (*Result, error) {
	zone, err := nativeWindowsZone()
	if err != nil {
		return nil, err
	}
	if zone.id == "" {
		return nil, errors.New("the system time zone has no ID")
	}
	offset := zone.utcOffset()
	return windowsResult(time.Now().UTC().Truncate(time.Second), zone.id, &offset), nil
}

func (w *Windows) powershellGet() (*Result, error) {
	cmd, err := w.conn.RunCommand(powershell.Encode(windowsDateCmd))
	if err != nil {
		return nil, fmt.Errorf("failed to get system date: %w", err)
	}

	return w.parse(cmd.Stdout)
}

func (w *Windows) parse(r io.Reader) (*Result, error) {
	content, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read date output: %w", err)
	}

	var res windowsDateResult
	if err := json.Unmarshal(content, &res); err != nil {
		return nil, fmt.Errorf("failed to parse date output: %w", err)
	}

	t, err := time.Parse(time.RFC3339, res.DateTime)
	if err != nil {
		return nil, fmt.Errorf("failed to parse datetime %q: %w", res.DateTime, err)
	}

	return windowsResult(t, res.Timezone, res.UtcOffset), nil
}

// windowsResult builds the result for a UTC time and the zone Windows reports.
func windowsResult(t time.Time, zoneID string, utcOffset *int64) *Result {
	// Windows reports its own zone IDs ("W. Europe Standard Time"), not IANA
	// names. CLDR maps them; an ID it does not know is kept as is.
	tz := zoneID
	if iana, ok := WindowsZoneToIANA(tz); ok {
		tz = iana
	}
	var windowsTZ *string
	if zoneID != "" {
		windowsTZ = &zoneID
	}

	lt, offset := localize(&t, tz, utcOffset)
	return &Result{
		Time:            lt,
		Timezone:        tz,
		WindowsTimezone: windowsTZ,
		UTCOffset:       offset,
	}
}
