// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package aix

import (
	"strings"
)

// SrcSubsystemStatus returns the Status column of a subsystem in `lssrc -s`
// or `lssrc -ls` output, such as active or inoperative, and whether the
// subsystem was listed.
//
//	Subsystem         Group            PID          Status
//	 inetd            tcpip            3539156      active
//	 inetd            tcpip                         inoperative
func SrcSubsystemStatus(out, subsystem string) (string, bool) {
	inTable := false
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			if inTable {
				break
			}
			continue
		}
		if fields[0] == "Subsystem" {
			inTable = true
			continue
		}
		if inTable && fields[0] == subsystem && len(fields) >= 2 {
			return fields[len(fields)-1], true
		}
	}
	return "", false
}

// InetdSubserver is one row of the Service table of `lssrc -ls inetd`.
type InetdSubserver struct {
	Name        string
	Command     string
	Description string
	Status      string
}

// ParseInetdSubservers reads the Service table of `lssrc -ls inetd`:
//
//	Service       Command                  Description              Status
//	 telnet       /usr/sbin/telnetd        telnetd -a               active
//	 time         internal                                          active
//
// A long command overflows into the Description column, so a row is split
// on whitespace: the first field is the service, the second the command,
// the last the status, and the fields between them the description.
func ParseInetdSubservers(out string) []InetdSubserver {
	res := []InetdSubserver{}
	inTable := false
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			if inTable {
				break
			}
			continue
		}
		if !inTable {
			if fields[0] == "Service" && len(fields) >= 2 && fields[1] == "Command" {
				inTable = true
			}
			continue
		}
		// every row has at least a service, a command and a status; a
		// shorter line is not a subserver row
		if len(fields) < 3 {
			continue
		}
		res = append(res, InetdSubserver{
			Name:        fields[0],
			Command:     fields[1],
			Description: strings.Join(fields[2:len(fields)-1], " "),
			Status:      fields[len(fields)-1],
		})
	}
	return res
}
