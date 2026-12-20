// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package date

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetDynamicTimeZoneInformation = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetDynamicTimeZoneInformation")

// dynamicTimeZoneInformation is DYNAMIC_TIME_ZONE_INFORMATION.
// https://learn.microsoft.com/en-us/windows/win32/api/timezoneapi/ns-timezoneapi-dynamic_time_zone_information
type dynamicTimeZoneInformation struct {
	windows.Timezoneinformation
	TimeZoneKeyName             [128]uint16
	DynamicDaylightTimeDisabled uint8
}

const timeZoneIDInvalid = 0xFFFFFFFF

// nativeWindowsZone reads the system time zone, from the call TimeZoneInfo.Local
// takes it from.
func nativeWindowsZone() (*windowsZone, error) {
	var tzi dynamicTimeZoneInformation
	r, _, err := procGetDynamicTimeZoneInformation.Call(uintptr(unsafe.Pointer(&tzi)))
	if uint32(r) == timeZoneIDInvalid {
		return nil, fmt.Errorf("GetDynamicTimeZoneInformation failed: %w", err)
	}
	return &windowsZone{
		id:           windows.UTF16ToString(tzi.TimeZoneKeyName[:]),
		period:       uint32(r),
		bias:         tzi.Bias,
		standardBias: tzi.StandardBias,
		daylightBias: tzi.DaylightBias,
	}, nil
}
