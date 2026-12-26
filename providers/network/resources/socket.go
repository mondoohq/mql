// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net"
	"strconv"

	"go.mondoo.com/mql/providers/network/resources/tlsshake/starttls"
)

func (s *mqlSocket) id() (string, error) {
	return s.Protocol.Data + "://" + net.JoinHostPort(s.Address.Data, strconv.Itoa(int(s.Port.Data))), nil
}

// startTls names the protocol that conventionally upgrades the socket's port
// to TLS. It reads the port number only and dials nothing, so a query can
// pass it to tls before any connection exists.
func (s *mqlSocket) startTls() (string, error) {
	return socketStartTls(s.Protocol.Data, s.Port.Data), nil
}

// socketStartTls is the convention behind socket.startTls. The upgrades are
// TCP exchanges, so a socket of any other transport has none.
func socketStartTls(protocol string, port int64) string {
	if protocol != "tcp" {
		return ""
	}
	return starttls.ForPort(port)
}
