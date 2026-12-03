// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestOpensslConfCmdMap(t *testing.T) {
	for _, tc := range []struct {
		name string
		cmds []opensslConfCmd
		want map[string]any
	}{
		{
			// Synthetic: no commands; no target showed this as a map.
			name: "none",
			want: map[string]any{},
		},
		{
			// Measured: nginx:latest and httpd:latest, 2026-12-03. Two Groups
			// commands, the handshake agreed only on the last one's secp384r1.
			name: "last value wins",
			cmds: []opensslConfCmd{{"Groups", "X25519MLKEM768"}, {"Groups", "secp384r1"}},
			want: map[string]any{"Groups": "secp384r1"},
		},
		{
			// Measured: httpd:latest, 2026-12-03. `curves secp384r1` after
			// `Groups X25519MLKEM768`: the handshake agreed only on secp384r1.
			name: "curves replaces groups",
			cmds: []opensslConfCmd{{"Groups", "X25519MLKEM768"}, {"curves", "secp384r1"}},
			want: map[string]any{"Groups": "secp384r1"},
		},
		{
			// Measured: nginx:latest, 2026-12-03. `groups secp384r1` alone:
			// the handshake agreed only on secp384r1.
			name: "lower-case groups",
			cmds: []opensslConfCmd{{"groups", "secp384r1"}},
			want: map[string]any{"Groups": "secp384r1"},
		},
		{
			// Synthetic: another command in two spellings keeps the first
			// spelling and the last value; no target showed this.
			name: "other names fold case-insensitively",
			cmds: []opensslConfCmd{{"Options", "ServerPreference"}, {"options", "-ServerPreference"}, {"Groups", "X25519"}},
			want: map[string]any{"Options": "-ServerPreference", "Groups": "X25519"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, opensslConfCmdMap(tc.cmds))
		})
	}
}
