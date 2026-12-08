// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package awsec2

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/cockroachdb/errors"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// IMDSProbe is what the host observed when it reached the instance metadata
// service.
type IMDSProbe struct {
	// Reachable is true when the endpoint answered with an HTTP status.
	Reachable bool
	// TokenRequired is true when a request without a session token is
	// refused (IMDSv2 required). Only meaningful when Reachable is true.
	TokenRequired bool
	// Version is "v1", "v2" or "v1+v2", and "" when the endpoint is not
	// reachable.
	Version string
}

const (
	imdsProbeDefaultEndpoint = "http://" + imdsAddr

	// curl exit codes that mean no HTTP answer arrived: the connection was
	// refused, or the request timed out.
	curlExitCouldNotConnect = 7
	curlExitTimeout         = 28
	// shell exit code for a command that is not installed
	exitCommandNotFound = 127
)

// imdsProbeEndpoint is a variable so tests can point the probe at a local
// server.
var imdsProbeEndpoint = imdsProbeDefaultEndpoint

// probeCurl is the curl invocation both probe requests share. It never
// keeps a response body: -o /dev/null discards it on the target, and only
// the status code (-w) is printed. -q ignores the user's .curlrc and
// --noproxy keeps a configured HTTP proxy from answering in the endpoint's
// place. Each request is bounded to one second.
const probeCurl = "curl -q -s -o /dev/null -w '%{http_code}' --noproxy '*' --connect-timeout 1 --max-time 1"

// imdsProbeTokenCmd requests a session token with a lifetime of one second.
// The token is written to /dev/null on the target and never leaves it.
func imdsProbeTokenCmd() string {
	return probeCurl + " -X PUT -H '" + imdsTTLHeader + ": 1' " + imdsProbeEndpoint + "/latest/api/token"
}

// imdsProbeIndexCmd requests the metadata index without a token. It names
// no credential path.
func imdsProbeIndexCmd() string {
	return probeCurl + " " + imdsProbeEndpoint + "/latest/" + metadataURLPath
}

// ProbeIMDS sends two requests to the instance metadata service from the
// target, through the connection: a PUT for a session token and a GET of
// the metadata index without a token. Neither response body is read.
func ProbeIMDS(conn shared.Connection, pf *inventory.Platform) (IMDSProbe, error) {
	if pf != nil && pf.IsFamily(inventory.FAMILY_WINDOWS) {
		return IMDSProbe{}, errors.New("the instance metadata probe is not supported on Windows")
	}
	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return IMDSProbe{}, errors.New("the instance metadata probe needs a connection that runs commands")
	}

	put, err := runProbeRequest(conn, imdsProbeTokenCmd())
	if err != nil {
		return IMDSProbe{}, err
	}
	get, err := runProbeRequest(conn, imdsProbeIndexCmd())
	if err != nil {
		return IMDSProbe{}, err
	}
	return interpretIMDSProbe(put, get)
}

// runProbeRequest runs one probe request and returns its HTTP status, or 0
// when no HTTP answer arrived (connection refused or timeout).
func runProbeRequest(conn shared.Connection, cmdString string) (int, error) {
	cmd, err := conn.RunCommand(cmdString)
	if err != nil {
		return 0, err
	}
	var out string
	if cmd.Stdout != nil {
		data, err := io.ReadAll(cmd.Stdout)
		if err != nil {
			return 0, err
		}
		out = strings.TrimSpace(string(data))
	}
	return parseProbeResult(cmd.ExitStatus, out)
}

// parseProbeResult maps curl's exit status and the status code it printed
// to an HTTP status, 0 for no answer, or an error for anything else.
func parseProbeResult(exitStatus int, out string) (int, error) {
	switch exitStatus {
	case 0:
		code, err := strconv.Atoi(out)
		if err != nil || len(out) != 3 || code < 100 {
			return 0, fmt.Errorf("unexpected status %q from the instance metadata probe", out)
		}
		return code, nil
	case curlExitCouldNotConnect, curlExitTimeout:
		if out != "" && out != "000" {
			return 0, fmt.Errorf("unexpected status %q from the instance metadata probe (curl exit status %d)", out, exitStatus)
		}
		return 0, nil
	case exitCommandNotFound:
		return 0, errors.New("no curl on target")
	default:
		return 0, fmt.Errorf("instance metadata probe failed (curl exit status %d)", exitStatus)
	}
}

// interpretIMDSProbe maps the status of the token request (put) and of the
// tokenless index request (get) to the probe result. 0 means no answer.
// A combination that does not answer the question unambiguously is an
// error, never a false.
func interpretIMDSProbe(put, get int) (IMDSProbe, error) {
	switch {
	case put == 0 && get == 0:
		return IMDSProbe{Reachable: false}, nil
	case put == 200 && get == 200:
		return IMDSProbe{Reachable: true, TokenRequired: false, Version: "v1+v2"}, nil
	case put == 200 && get == 401:
		return IMDSProbe{Reachable: true, TokenRequired: true, Version: "v2"}, nil
	case put >= 400 && put < 500 && get == 200:
		// the token endpoint answered and refused; tokenless requests work
		return IMDSProbe{Reachable: true, TokenRequired: false, Version: "v1"}, nil
	default:
		return IMDSProbe{}, fmt.Errorf("instance metadata probe returned an unexpected answer: token request %s, metadata request %s",
			statusText(put), statusText(get))
	}
}

func statusText(code int) string {
	if code == 0 {
		return "no answer"
	}
	return strconv.Itoa(code)
}
