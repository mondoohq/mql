// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/id/awsec2"
	"go.mondoo.com/mql/providers/os/resources/cloud"
)

func TestIMDSProbeApplies(t *testing.T) {
	runs := shared.Capability_RunCommand | shared.Capability_File
	tests := []struct {
		name      string
		connType  shared.ConnectionType
		caps      shared.Capabilities
		provider  cloud.Provider
		want      bool
		wantError string
	}{
		// Synthetic: the probe runs on the host over local and ssh connections on AWS.
		{name: "local on aws", connType: shared.Type_Local, caps: runs, provider: cloud.AWS, want: true},
		{name: "ssh on aws", connType: shared.Type_SSH, caps: runs, provider: cloud.AWS, want: true},
		// Synthetic: another cloud, or none, makes the fields null on every connection.
		{name: "ssh on gcp", connType: shared.Type_SSH, caps: runs, provider: cloud.GCP, want: false},
		{name: "container on gcp", connType: shared.Type_DockerContainer, caps: runs, provider: cloud.GCP, want: false},
		{name: "image on gcp", connType: shared.Type_DockerImage, caps: shared.Capability_File, provider: cloud.GCP, want: false},
		{name: "ssh on no cloud", connType: shared.Type_SSH, caps: runs, provider: cloud.UNKNOWN, want: false},
		// Synthetic: a container or image on AWS would not describe a host.
		{name: "container", connType: shared.Type_DockerContainer, caps: runs, provider: cloud.AWS, wantError: "docker-container"},
		{name: "image", connType: shared.Type_DockerImage, caps: shared.Capability_File, provider: cloud.AWS, wantError: "docker-image"},
		{name: "mounted filesystem", connType: shared.Type_FileSystem, caps: shared.Capability_File, provider: cloud.AWS, wantError: "filesystem"},
		{name: "device", connType: shared.Type_Device, caps: shared.Capability_File, provider: cloud.AWS, wantError: "device"},
		// Synthetic: a host connection that cannot run commands.
		{name: "ssh without commands", connType: shared.Type_SSH, caps: shared.Capability_File, provider: cloud.AWS, wantError: "runs commands"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := imdsProbeApplies(tc.connType, tc.caps, tc.provider)
			if tc.wantError != "" {
				require.ErrorContains(t, err, tc.wantError)
				assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(err))
				assert.False(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestClassifyIMDSProbeError(t *testing.T) {
	plain := errors.New("connection lost")
	tests := []struct {
		name string
		err  error
		want llx.ErrorKind
	}{
		// Synthetic: a target the probe cannot run on.
		{name: "unsupported target", err: fmt.Errorf("no curl on target: %w", awsec2.ErrIMDSProbeUnsupported), want: llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE},
		// Synthetic: one request timed out, or the endpoint failed.
		{name: "index timed out", err: &awsec2.IMDSProbeAnswerError{Token: 200, Index: 0}, want: llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		{name: "server error", err: &awsec2.IMDSProbeAnswerError{Token: 500, Index: 500}, want: llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		// Synthetic: both requests answered with a pair the endpoint does not give.
		{name: "unexpected pair", err: &awsec2.IMDSProbeAnswerError{Token: 404, Index: 401}, want: llx.ErrorKind_ERROR_KIND_MALFORMED_DATA},
		// Synthetic: a failure of the connection keeps no kind.
		{name: "other", err: plain, want: llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyIMDSProbeError(tc.err)
			assert.Equal(t, tc.want, llx.KindOf(got))
			assert.ErrorContains(t, got, tc.err.Error())
		})
	}
}

// imdsInstance is a cloud.instance on a connection of the given type whose
// cloud is already known, so the fields decide without probing.
func imdsInstance(t *testing.T, conn shared.Connection, provider cloud.Provider) *mqlCloudInstance {
	t.Helper()
	i := &mqlCloudInstance{MqlRuntime: &plugin.Runtime{Connection: conn}}
	i.provider = provider
	return i
}

// imdsHostConn is an ssh connection that answers every command from a
// function returning the exit status and stdout.
type imdsHostConn struct {
	shared.Connection
	answer func(cmd string) (int, string)
	ran    []string
}

func (c *imdsHostConn) Type() shared.ConnectionType { return shared.Type_SSH }
func (c *imdsHostConn) Capabilities() shared.Capabilities {
	return shared.Capability_RunCommand | shared.Capability_File
}

func (c *imdsHostConn) Asset() *inventory.Asset {
	return &inventory.Asset{Platform: &inventory.Platform{Name: "amazonlinux", Family: []string{"linux", "unix", "os"}}}
}

func (c *imdsHostConn) RunCommand(cmd string) (*shared.Command, error) {
	c.ran = append(c.ran, cmd)
	exit, out := c.answer(cmd)
	return &shared.Command{ExitStatus: exit, Stdout: bytes.NewBufferString(out), Stderr: &bytes.Buffer{}}, nil
}

func TestCloudInstanceIMDSFields(t *testing.T) {
	t.Run("null on another cloud", func(t *testing.T) {
		// Synthetic: a GCP instance; no request is sent.
		conn, err := mock.New(0, &inventory.Asset{})
		require.NoError(t, err)
		i := imdsInstance(t, conn, cloud.GCP)

		reachable := i.GetImdsReachable()
		require.NoError(t, reachable.Error)
		assert.True(t, reachable.IsNull())
		required := i.GetImdsTokenRequired()
		require.NoError(t, required.Error)
		assert.True(t, required.IsNull())
		versions := i.GetImdsVersions()
		require.NoError(t, versions.Error)
		assert.True(t, versions.IsNull())
	})

	t.Run("not applicable on a connection that is not a host", func(t *testing.T) {
		// Synthetic: an AWS instance read through a connection that is
		// neither local nor ssh.
		conn, err := mock.New(0, &inventory.Asset{})
		require.NoError(t, err)
		i := imdsInstance(t, conn, cloud.AWS)

		for _, fieldErr := range []error{
			i.GetImdsReachable().Error, i.GetImdsTokenRequired().Error, i.GetImdsVersions().Error,
		} {
			require.Error(t, fieldErr)
			assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(fieldErr))
		}
	})

	t.Run("one probe feeds every field", func(t *testing.T) {
		// Synthetic: an ssh host whose curl reports a token (200) and a
		// refused tokenless request (401).
		conn := &imdsHostConn{answer: func(cmd string) (int, string) {
			switch {
			case strings.Contains(cmd, "command -v curl"):
				return 0, "/usr/bin/curl"
			case strings.Contains(cmd, "-X PUT"):
				return 0, "200"
			default:
				return 0, "401"
			}
		}}
		i := imdsInstance(t, conn, cloud.AWS)

		assert.Equal(t, true, i.GetImdsReachable().Data)
		assert.Equal(t, true, i.GetImdsTokenRequired().Data)
		assert.False(t, i.GetImdsTokenRequired().IsNull())
		assert.Equal(t, []any{"v2"}, i.GetImdsVersions().Data)
		assert.Len(t, conn.ran, 3, "the curl check and two requests, once")
	})

	t.Run("a host without curl is not applicable, asked once", func(t *testing.T) {
		// Synthetic: an ssh host where the shell finds no curl.
		conn := &imdsHostConn{answer: func(string) (int, string) { return 1, "" }}
		i := imdsInstance(t, conn, cloud.AWS)

		for _, fieldErr := range []error{
			i.GetImdsReachable().Error, i.GetImdsTokenRequired().Error, i.GetImdsVersions().Error,
		} {
			require.ErrorContains(t, fieldErr, "no curl on target")
			assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(fieldErr))
		}
		assert.Len(t, conn.ran, 1)
	})

	t.Run("token requirement is null when no answer decides it", func(t *testing.T) {
		// Synthetic: nothing answered the probe.
		conn, err := mock.New(0, &inventory.Asset{})
		require.NoError(t, err)
		i := imdsInstance(t, conn, cloud.AWS)
		i.imdsProbed = true
		i.imdsProbe = &awsec2.IMDSProbe{Reachable: false, Versions: []string{}}

		reachable := i.GetImdsReachable()
		assert.False(t, reachable.IsNull())
		assert.Equal(t, false, reachable.Data)
		assert.True(t, i.GetImdsTokenRequired().IsNull())
		versions := i.GetImdsVersions()
		assert.False(t, versions.IsNull())
		assert.Empty(t, versions.Data)
	})
}
