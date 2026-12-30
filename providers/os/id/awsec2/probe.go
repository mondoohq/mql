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

// IMDSProbe is what the account running the scan observed when it sent a
// token request and a tokenless request to the instance metadata service.
type IMDSProbe struct {
	// Reachable is true when either request got an HTTP answer.
	Reachable bool
	// TokenRequired is true when a request without a session token is
	// refused (IMDSv2 required), false when it is served, and nil when no
	// answer decides it.
	TokenRequired *bool
	// Versions are the API versions that answered: "v1", "v2". Empty when
	// the endpoint did not answer or serves nothing.
	Versions []string
}

// ErrIMDSProbeUnsupported marks a target the probe cannot run on: Windows,
// a host without curl, or a connection that runs no commands.
var ErrIMDSProbeUnsupported = errors.New("instance metadata probe not supported")

// IMDSProbeAnswerError is a pair of answers that does not say whether the
// endpoint requires a token. 0 means the request got no HTTP answer.
type IMDSProbeAnswerError struct {
	Token, Index int
}

func (e *IMDSProbeAnswerError) Error() string {
	return fmt.Sprintf("instance metadata probe returned an unexpected answer: token request %s, metadata request %s",
		statusText(e.Token), statusText(e.Index))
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
		return IMDSProbe{}, errors.Wrap(ErrIMDSProbeUnsupported, "the probe does not run on Windows")
	}
	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return IMDSProbe{}, errors.Wrap(ErrIMDSProbeUnsupported, "the connection runs no commands")
	}
	// Asked first and through sh: a privilege wrapper reports a missing
	// command with its own exit status, not the shell's 127.
	cmd, err := conn.RunCommand(curlProbeCmd)
	if err != nil {
		return IMDSProbe{}, err
	}
	if cmd.ExitStatus != 0 {
		return IMDSProbe{}, errNoCurl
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

var errNoCurl = errors.Wrap(ErrIMDSProbeUnsupported, "no curl on target")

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
		return 0, errNoCurl
	default:
		return 0, fmt.Errorf("instance metadata probe failed (curl exit status %d)", exitStatus)
	}
}

// interpretIMDSProbe maps the status of the token request (put) and of the
// tokenless index request (get) to the probe result. 0 means no answer.
// The tokenless request decides whether a token is required. A pair that
// does not decide it is an error, never a false.
func interpretIMDSProbe(put, get int) (IMDSProbe, error) {
	yes, no := true, false
	putRefused := put >= 400 && put < 500
	switch {
	case put == 0 && get == 0:
		return IMDSProbe{Reachable: false, Versions: []string{}}, nil
	case put == 200 && get == 200:
		return IMDSProbe{Reachable: true, TokenRequired: &no, Versions: []string{"v1", "v2"}}, nil
	case put == 200 && get == 401:
		return IMDSProbe{Reachable: true, TokenRequired: &yes, Versions: []string{"v2"}}, nil
	case (put == 0 || putRefused) && get == 200:
		// Tokenless requests are served although the token request was
		// refused or lost. A token response is sent with a hop limit, so it
		// does not arrive in a container network one hop further away.
		return IMDSProbe{Reachable: true, TokenRequired: &no, Versions: []string{"v1"}}, nil
	case put == 0 && get == 401:
		// The token response was lost on the way, the endpoint still refuses
		// a request without one.
		return IMDSProbe{Reachable: true, TokenRequired: &yes, Versions: []string{"v2"}}, nil
	case put == 403 && get == 403:
		// AWS documents 403 as the answer of an endpoint that is turned off
		// (HttpEndpoint disabled). Not verified on an EC2 instance. The
		// endpoint answered and serves nothing, so no version is listed and
		// whether it would require a token is unknown.
		return IMDSProbe{Reachable: true, Versions: []string{}}, nil
	default:
		return IMDSProbe{}, &IMDSProbeAnswerError{Token: put, Index: get}
	}
}

func statusText(code int) string {
	if code == 0 {
		return "no answer"
	}
	return strconv.Itoa(code)
}
