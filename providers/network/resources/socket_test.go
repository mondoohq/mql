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
		// Measured: a provider built from this change, 2026-12-25. tls.socket.startTls
		// read "smtp" on smtp.gmail.com:587, "imap" on imap.gmail.com:143 and an
		// empty value on smtp.gmail.com:465 and www.mondoo.com:443.
		{"tcp", 587, "smtp"},
		{"tcp", 143, "imap"},
		{"tcp", 465, ""},
		{"tcp", 443, ""},
		// Synthetic: the other ports the starttls package has an upgrade for; no
		// target showed this.
		{"tcp", 25, "smtp"},
		{"tcp", 110, "pop3"},
		{"tcp", 389, "ldap"},
		{"tcp", 21, "ftp"},
		{"tcp", 5222, "xmpp"},
		{"tcp", 5269, "xmpp-server"},
		{"tcp", 5432, "postgres"},
		// Synthetic: ports that speak TLS from the first byte and an unmapped port
		// have no upgrade to name; no target showed this.
		{"tcp", 636, ""},
		{"tcp", 993, ""},
		{"tcp", 995, ""},
		{"tcp", 8080, ""},
		// Synthetic: the upgrades are TCP exchanges, so a UDP socket names none;
		// no target showed this.
		{"udp", 25, ""},
		{"udp", 389, ""},
	}
	for _, tc := range tests {
		assert.Equal(t, tc.want, socketStartTls(tc.protocol, tc.port), "%s/%d", tc.protocol, tc.port)
	}
}
