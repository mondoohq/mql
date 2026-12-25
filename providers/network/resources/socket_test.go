// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSocketStartTls(t *testing.T) {
	tests := []struct {
		protocol string
		port     int64
		want     string
	}{
		{"tcp", 25, "smtp"},
		{"tcp", 587, "smtp"},
		{"tcp", 143, "imap"},
		{"tcp", 110, "pop3"},
		{"tcp", 389, "ldap"},
		{"tcp", 21, "ftp"},
		{"tcp", 5222, "xmpp"},
		{"tcp", 5269, "xmpp-server"},
		{"tcp", 5432, "postgres"},
		// TLS from the first byte: no upgrade to name
		{"tcp", 443, ""},
		{"tcp", 465, ""},
		{"tcp", 636, ""},
		{"tcp", 993, ""},
		{"tcp", 995, ""},
		{"tcp", 8080, ""},
		// the upgrades are TCP exchanges
		{"udp", 25, ""},
		{"udp", 389, ""},
	}
	for _, tc := range tests {
		assert.Equal(t, tc.want, socketStartTls(tc.protocol, tc.port), "%s/%d", tc.protocol, tc.port)
	}
}
