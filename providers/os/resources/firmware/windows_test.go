// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package firmware

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseWindowsSMBIOSIntelME(t *testing.T) {
	// Measured: fwupd's test record, base64-encoded as PowerShell prints
	// MSSmBios_RawSMBiosTables.
	me, err := ParseWindowsSMBIOSIntelME(strings.NewReader(base64.StdEncoding.EncodeToString(smbiosTableCSME16(t)) + "\r\n"))
	require.NoError(t, err)
	require.NotNil(t, me)
	assert.Equal(t, "16.1.32.2473", me.Version)
	assert.Equal(t, "smbios-fvi", me.Plugin)

	// Synthetic: no output, and output that is not base64.
	me, err = ParseWindowsSMBIOSIntelME(strings.NewReader("\r\n"))
	require.NoError(t, err)
	assert.Nil(t, me)
	_, err = ParseWindowsSMBIOSIntelME(strings.NewReader("Get-CimInstance : Access denied"))
	require.Error(t, err)
}
