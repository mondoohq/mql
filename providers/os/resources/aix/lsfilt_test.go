// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package aix

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lsfilt -v4 on AIX 7.3 TL4 SP2 after a deny rule for tcp port 47999 was
// added; the table holds the default rules and the IKE placement marker.
func TestParseLsfilt(t *testing.T) {
	out, err := os.ReadFile("testdata/lsfilt_v4_aix73.txt")
	require.NoError(t, err)
	filters := ParseLsfilt(string(out), 4)

	ids := []int{}
	for _, f := range filters {
		ids = append(ids, f.ID)
	}
	assert.Equal(t, []int{1, 3, 0}, ids, "the dynamic placement rule 2 is left out")

	deny := filters[1]
	assert.Equal(t, 4, deny.Version)
	assert.Equal(t, "deny", deny.Attrs["Rule action"])
	assert.Equal(t, "tcp", deny.Attrs["Protocol"])
	assert.Equal(t, "eq 47999", deny.Attrs["Destination Port"], "runs of spaces collapse")
	assert.Equal(t, "mql test deny", deny.Attrs["Description"])

	assert.Equal(t, "permit", filters[2].Attrs["Rule action"])
}

// Measured: lsfilt -v 4 -a on AIX 7.3 TL4 SP2 (7300-04-02), 2026-12-05,
// after mkfilt -v 4 -u loaded the default rule table.
func TestParseLsfiltActive(t *testing.T) {
	out, err := os.ReadFile("testdata/lsfilt_v4_active_aix73.txt")
	require.NoError(t, err)
	assert.False(t, LsfiltInactive(string(out)))
	filters := ParseLsfilt(string(out), 4)
	require.Len(t, filters, 1, "the dynamic placement rule 1 is left out")
	assert.Equal(t, 2, filters[0].ID, "active rules are numbered by the kernel, not the table")
	assert.Equal(t, "permit", filters[0].Attrs["Rule action"])
	assert.Equal(t, "", filters[0].Attrs["Description"])
}

func TestLsfiltInactive(t *testing.T) {
	// Measured: lsfilt -v 4 -a on AIX 7.3 TL4 SP2 with ipsec_v4 Available and
	// filter support not loaded (before mkfilt -v 4 -u), 2026-12-05.
	assert.True(t, LsfiltInactive("IPv4 filter is currently inactive.\n"))
	// Synthetic: the IPv6 wording of the same message; no target showed it.
	assert.True(t, LsfiltInactive("IPv6 filter is currently inactive.\n"))
	assert.False(t, LsfiltInactive(""))
}
