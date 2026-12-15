// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package firmware

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/windows"
)

var (
	// guidDevInterfaceHECI is the device interface the Intel MEI driver
	// registers (GUID_DEVINTERFACE_HECI in Intel's metee library).
	guidDevInterfaceHECI = windows.GUID{Data1: 0xE2D1FF34, Data2: 0x3458, Data3: 0x49A9,
		Data4: [8]byte{0x88, 0xDA, 0x8E, 0x69, 0x15, 0xCE, 0x9B, 0xE5}}
	// guidMKHI is the MKHI firmware client of the CSME, TXE and SPS. The
	// graphics system controller of a discrete Intel GPU has no such client,
	// so connecting to it skips that device.
	guidMKHI = windows.GUID{Data1: 0x8E6A6715, Data2: 0x9ABC, Data3: 0x4043,
		Data4: [8]byte{0x88, 0xEF, 0x9E, 0x39, 0xC6, 0xF6, 0x3E, 0x0F}}
)

const (
	// IOCTL_TEEDRIVER_CONNECT_CLIENT: CTL_CODE(0x8000, 0x801,
	// METHOD_BUFFERED, FILE_READ_ACCESS|FILE_WRITE_ACCESS).
	ioctlTeeDriverConnectClient = 0x8000E004
	// fwClientSize is the packed FW_CLIENT answer: a 32-bit maximum message
	// length and a protocol version byte.
	fwClientSize = 5
	// heciTimeoutMs bounds each step of the exchange, so a firmware that
	// never answers cannot hold the scan.
	heciTimeoutMs = 5000
	// maxMKHIMessage caps the read buffer whatever the driver reports.
	maxMKHIMessage = 4096
)

// readIntelMEMKHI asks the firmware for its version through the Intel MEI
// driver: it connects to the MKHI client and sends GET_FW_VERSION, the
// read-only request the Linux mei driver sends at boot. It needs the MEI
// driver and, on most systems, administrator rights to open the device.
func readIntelMEMKHI() (string, bool) {
	paths, err := windows.CM_Get_Device_Interface_List("", &guidDevInterfaceHECI, windows.CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
	if err != nil {
		log.Debug().Err(err).Msg("mql[firmware]> could not list the Intel MEI devices")
		return "", false
	}
	for _, p := range paths {
		if p == "" {
			continue
		}
		version, err := mkhiFirmwareVersion(p)
		if err != nil {
			log.Debug().Err(err).Str("device", p).Msg("mql[firmware]> could not read the Intel ME firmware version")
			continue
		}
		return version, true
	}
	return "", false
}

func mkhiFirmwareVersion(devicePath string) (string, error) {
	name, err := windows.UTF16PtrFromString(devicePath)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(name,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		return "", fmt.Errorf("open: %w", err)
	}
	defer func() { _ = windows.CloseHandle(h) }()

	guid := new(windows.GUID)
	*guid = guidMKHI
	client := make([]byte, fwClientSize)
	if _, err := heciOverlapped(h, func(ov *windows.Overlapped) error {
		return windows.DeviceIoControl(h, ioctlTeeDriverConnectClient,
			(*byte)(unsafe.Pointer(guid)), uint32(unsafe.Sizeof(*guid)),
			&client[0], uint32(len(client)), nil, ov)
	}); err != nil {
		return "", fmt.Errorf("connect to the MKHI client: %w", err)
	}
	runtime.KeepAlive(guid)

	maxLen := int(uint32(client[0]) | uint32(client[1])<<8 | uint32(client[2])<<16 | uint32(client[3])<<24)
	if maxLen < mkhiHeaderSize+mkhiVersionBlockSize || maxLen > maxMKHIMessage {
		maxLen = maxMKHIMessage
	}

	req := make([]byte, len(MKHIGetFwVersionRequest))
	copy(req, MKHIGetFwVersionRequest)
	if _, err := heciOverlapped(h, func(ov *windows.Overlapped) error {
		return windows.WriteFile(h, req, nil, ov)
	}); err != nil {
		return "", fmt.Errorf("send GET_FW_VERSION: %w", err)
	}
	runtime.KeepAlive(req)

	resp := make([]byte, maxLen)
	n, err := heciOverlapped(h, func(ov *windows.Overlapped) error {
		return windows.ReadFile(h, resp, nil, ov)
	})
	if err != nil {
		return "", fmt.Errorf("read GET_FW_VERSION answer: %w", err)
	}
	return ParseMKHIFwVersion(resp[:n])
}

// heciOverlapped starts one overlapped operation on h and waits for it at
// most heciTimeoutMs, cancelling it on timeout. It returns the bytes
// transferred.
func heciOverlapped(h windows.Handle, start func(*windows.Overlapped) error) (uint32, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseHandle(ev) }()

	// Allocated on the heap: the driver writes to it until the operation
	// completes.
	ov := new(windows.Overlapped)
	ov.HEvent = ev
	defer runtime.KeepAlive(ov)

	if err := start(ov); err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}

	var n uint32
	event, err := windows.WaitForSingleObject(ev, heciTimeoutMs)
	if err != nil {
		_ = windows.CancelIoEx(h, ov)
		_ = windows.GetOverlappedResult(h, ov, &n, true)
		return 0, err
	}
	if event != windows.WAIT_OBJECT_0 {
		// Wait for the cancelled operation to finish before ov goes away.
		_ = windows.CancelIoEx(h, ov)
		_ = windows.GetOverlappedResult(h, ov, &n, true)
		return 0, errors.New("timed out")
	}
	if err := windows.GetOverlappedResult(h, ov, &n, false); err != nil {
		return 0, err
	}
	return n, nil
}
