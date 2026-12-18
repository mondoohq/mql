// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package windows

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procEvtOpenChannelConfig        = wevtapi.NewProc("EvtOpenChannelConfig")
	procEvtGetChannelConfigProperty = wevtapi.NewProc("EvtGetChannelConfigProperty")
	procEvtOpenLog                  = wevtapi.NewProc("EvtOpenLog")
	procEvtGetLogInfo               = wevtapi.NewProc("EvtGetLogInfo")
)

// EVT_CHANNEL_CONFIG_PROPERTY_ID, EVT_LOG_PROPERTY_ID, EVT_OPEN_LOG_FLAGS and
// EVT_VARIANT_TYPE values from winevt.h.
const (
	evtChannelConfigEnabled           = 0
	evtChannelConfigClassicEventlog   = 4
	evtChannelLoggingConfigRetention  = 6
	evtChannelLoggingConfigAutoBackup = 7
	evtChannelLoggingConfigMaxSize    = 8
	evtChannelLoggingConfigLogFile    = 9

	evtLogNumberOfLogRecords = 5

	evtOpenChannelPath = 0x1

	evtVarTypeNull    = 0
	evtVarTypeString  = 1
	evtVarTypeUint64  = 10
	evtVarTypeBoolean = 13
)

// evtVariant is EVT_VARIANT. value holds the union: the number itself, or for
// a string a pointer into the buffer the variant was read into.
// https://learn.microsoft.com/en-us/windows/win32/api/winevt/ns-winevt-evt_variant
type evtVariant struct {
	value uint64
	count uint32
	typ   uint32
}

// stringPtr reads the union as the LPCWSTR it holds for evtVarTypeString.
// Converting value itself to a pointer is what go vet rejects.
func (v *evtVariant) stringPtr() *uint16 {
	return *(**uint16)(unsafe.Pointer(&v.value))
}

// NativeEventLogChannel reads what EventLogChannelScript reads, from the same
// API that Get-WinEvent -ListLog uses. Like the script, it fails as a whole
// when the channel is unknown or the caller may not read the log, so that the
// caller can fall back to the script for the error.
func NativeEventLogChannel(name string) (*EventLogChannel, error) {
	if err := wevtapi.Load(); err != nil {
		return nil, err
	}
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}

	config, _, callErr := procEvtOpenChannelConfig.Call(0, uintptr(unsafe.Pointer(path)), 0)
	if config == 0 {
		return nil, fmt.Errorf("EvtOpenChannelConfig: %w", callErr)
	}
	defer evtClose(config)

	res := &EventLogChannel{LogName: name, SystemRoot: os.Getenv("SystemRoot")}
	if res.IsEnabled, err = evtBool(evtGetChannelConfigProperty, config, evtChannelConfigEnabled); err != nil {
		return nil, err
	}
	if res.IsClassicLog, err = evtBool(evtGetChannelConfigProperty, config, evtChannelConfigClassicEventlog); err != nil {
		return nil, err
	}
	retention, err := evtBool(evtGetChannelConfigProperty, config, evtChannelLoggingConfigRetention)
	if err != nil {
		return nil, err
	}
	autoBackup, err := evtBool(evtGetChannelConfigProperty, config, evtChannelLoggingConfigAutoBackup)
	if err != nil {
		return nil, err
	}
	res.LogMode = eventLogMode(retention, autoBackup)
	if res.MaximumSizeInBytes, err = evtInt(evtGetChannelConfigProperty, config, evtChannelLoggingConfigMaxSize); err != nil {
		return nil, err
	}
	if res.LogFilePath, err = evtString(evtGetChannelConfigProperty, config, evtChannelLoggingConfigLogFile); err != nil {
		return nil, err
	}

	// Get-WinEvent opens the log too, and reports no channel at all when that
	// is refused, even though its configuration is readable.
	eventLog, _, callErr := procEvtOpenLog.Call(0, uintptr(unsafe.Pointer(path)), evtOpenChannelPath)
	if eventLog == 0 {
		return nil, fmt.Errorf("EvtOpenLog: %w", callErr)
	}
	defer evtClose(eventLog)
	if res.RecordCount, err = evtInt(evtGetLogInfo, eventLog, evtLogNumberOfLogRecords); err != nil {
		return nil, err
	}
	return res, nil
}

// evtGetter reads one property as an evtVariant into a buffer of size bytes,
// and reports the bytes it needs in used.
type evtGetter func(handle uintptr, id, size uint32, buf *evtVariant, used *uint32) error

func evtGetChannelConfigProperty(config uintptr, id, size uint32, buf *evtVariant, used *uint32) error {
	r, _, err := procEvtGetChannelConfigProperty.Call(config, uintptr(id), 0, uintptr(size),
		uintptr(unsafe.Pointer(buf)), uintptr(unsafe.Pointer(used)))
	if r == 0 {
		return fmt.Errorf("EvtGetChannelConfigProperty %d: %w", id, err)
	}
	return nil
}

// evtGetLogInfo has no flags argument, unlike EvtGetChannelConfigProperty.
func evtGetLogInfo(eventLog uintptr, id, size uint32, buf *evtVariant, used *uint32) error {
	r, _, err := procEvtGetLogInfo.Call(eventLog, uintptr(id), uintptr(size),
		uintptr(unsafe.Pointer(buf)), uintptr(unsafe.Pointer(used)))
	if r == 0 {
		return fmt.Errorf("EvtGetLogInfo %d: %w", id, err)
	}
	return nil
}

// evtProperty reads one property. The variant is the first element of the
// returned buffer, which also holds the string the variant points to.
func evtProperty(get evtGetter, handle uintptr, id uint32) ([]evtVariant, error) {
	const variantSize = uint32(unsafe.Sizeof(evtVariant{}))
	buf := make([]evtVariant, 32)
	var used uint32
	err := get(handle, id, uint32(len(buf))*variantSize, &buf[0], &used)
	if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		buf = make([]evtVariant, used/variantSize+1)
		err = get(handle, id, uint32(len(buf))*variantSize, &buf[0], &used)
	}
	if err != nil {
		return nil, err
	}
	return buf, nil
}

// A property without a value reads as false, 0 or "", as in the script.

func evtBool(get evtGetter, handle uintptr, id uint32) (bool, error) {
	buf, err := evtProperty(get, handle, id)
	if err != nil {
		return false, err
	}
	switch buf[0].typ {
	case evtVarTypeNull:
		return false, nil
	case evtVarTypeBoolean:
		// BOOL is the low 32 bits of the union
		return uint32(buf[0].value) != 0, nil
	}
	return false, fmt.Errorf("unexpected type for Event Log property %d: %d", id, buf[0].typ)
}

func evtInt(get evtGetter, handle uintptr, id uint32) (int64, error) {
	buf, err := evtProperty(get, handle, id)
	if err != nil {
		return 0, err
	}
	switch buf[0].typ {
	case evtVarTypeNull:
		return 0, nil
	case evtVarTypeUint64:
		return int64(buf[0].value), nil
	}
	return 0, fmt.Errorf("unexpected type for Event Log property %d: %d", id, buf[0].typ)
}

func evtString(get evtGetter, handle uintptr, id uint32) (string, error) {
	buf, err := evtProperty(get, handle, id)
	if err != nil {
		return "", err
	}
	switch buf[0].typ {
	case evtVarTypeNull:
		return "", nil
	case evtVarTypeString:
		s := windows.UTF16PtrToString(buf[0].stringPtr())
		runtime.KeepAlive(buf)
		return s, nil
	}
	return "", fmt.Errorf("unexpected type for Event Log property %d: %d", id, buf[0].typ)
}
