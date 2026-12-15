// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// rpcProgram is one line of `rpcinfo -p`.
type rpcProgram struct {
	Program  int64
	Version  int64
	Protocol string
	Port     int64
	Name     string
}

// parseRpcinfo parses the output of `rpcinfo -p`:
//
//	program vers proto   port  service
//	 100000    4   tcp    111  portmapper
//	 100024    1   udp  53699
//
// The service column is missing when /etc/rpc does not name the program.
// A line that does not parse is an error, so a changed layout is reported
// instead of yielding a shorter list.
func parseRpcinfo(out string) ([]rpcProgram, error) {
	res := []rpcProgram{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] == "program" {
			continue
		}
		if len(fields) < 4 || len(fields) > 5 {
			return nil, fmt.Errorf("unexpected rpcinfo line: %q", line)
		}
		program, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("unexpected rpcinfo program number in line %q", line)
		}
		version, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("unexpected rpcinfo version in line %q", line)
		}
		port, err := strconv.ParseInt(fields[3], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("unexpected rpcinfo port in line %q", line)
		}
		p := rpcProgram{Program: program, Version: version, Protocol: fields[2], Port: port}
		if len(fields) == 5 {
			p.Name = fields[4]
		}
		res = append(res, p)
	}
	return res, nil
}

// rpcPortmapperDown reports whether rpcinfo failed because no portmapper
// answers, in which case no program is registered. rpcinfo -p prints
// "can't contact portmapper"; the TI-RPC rpcinfo prints "can't contact
// rpcbind" for its rpcbind queries.
func rpcPortmapperDown(stderr string) bool {
	return strings.Contains(stderr, "can't contact portmapper") ||
		strings.Contains(stderr, "can't contact rpcbind")
}

func (r *mqlRpc) id() (string, error) {
	return "rpc", nil
}

func (r *mqlRpc) programs() ([]any, error) {
	conn, ok := r.MqlRuntime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil, llx.NotApplicable(errors.New("rpc.programs needs a running system, and this connection cannot run commands"))
	}

	o, err := CreateResource(r.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData("rpcinfo -p"),
	})
	if err != nil {
		return nil, err
	}
	cmd := o.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return nil, exit.Error
	}
	stdout := cmd.GetStdout()
	if stdout.Error != nil {
		return nil, stdout.Error
	}
	stderr := cmd.GetStderr()
	if stderr.Error != nil {
		return nil, stderr.Error
	}
	if exit.Data != 0 {
		if rpcPortmapperDown(stderr.Data) {
			return []any{}, nil
		}
		return nil, fmt.Errorf("rpcinfo -p exited with %d: %s", exit.Data, strings.TrimSpace(stderr.Data))
	}

	programs, err := parseRpcinfo(stdout.Data)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(programs))
	for _, p := range programs {
		o, err := CreateResource(r.MqlRuntime, "rpc.program", map[string]*llx.RawData{
			"__id":     llx.StringData(fmt.Sprintf("rpc.program/%d/%d/%s/%d", p.Program, p.Version, p.Protocol, p.Port)),
			"program":  llx.IntData(p.Program),
			"version":  llx.IntData(p.Version),
			"protocol": llx.StringData(p.Protocol),
			"port":     llx.IntData(p.Port),
			"name":     llx.StringData(p.Name),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, o)
	}
	return res, nil
}
