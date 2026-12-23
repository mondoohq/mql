// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	rawsftp "github.com/pkg/sftp"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/ssh/cat"
	"golang.org/x/crypto/ssh"
)

func TestSSHDefaultSettings(t *testing.T) {
	conn := &Connection{
		conf: &inventory.Config{
			Sudo: &inventory.Sudo{
				Active: true,
			},
		},
	}
	conn.setDefaultSettings()
	assert.Equal(t, int32(22), conn.conf.Port)
	// the executable is resolved against the target after connecting
	assert.Equal(t, "", conn.conf.Sudo.Executable)
}

func TestVerifyError(t *testing.T) {
	sudo := &inventory.Sudo{Active: true, Executable: "sudo"}
	doas := &inventory.Sudo{Active: true, Executable: "doas"}

	assert.EqualError(t, verifyError(sudo, "sh: 1: sudo: not found\n"), "sudo command is missing on target")
	assert.EqualError(t, verifyError(doas, "sh: doas: not found\n"), "doas command is missing on target")
	assert.EqualError(t, verifyError(sudo, "sudo: a password is required\n"),
		"could not establish connection: sudo password is not supported yet, configure password-less sudo")
	assert.EqualError(t, verifyError(sudo, "sudo: A terminal is required to authenticate\n"),
		"could not establish connection: sudo password is not supported yet, configure password-less sudo")
	assert.EqualError(t, verifyError(doas, "doas: Authentication required\n"),
		"could not establish connection: doas password is not supported yet, configure password-less doas")
	assert.EqualError(t, verifyError(doas, "doas: a tty is required\n"),
		"could not establish connection: doas password is not supported yet, configure password-less doas")
	assert.EqualError(t, verifyError(sudo, "sudo: sorry, you must have a tty to run sudo\n"),
		"could not establish connection: sudo requires a terminal (Defaults requiretty), which a scan does not have; exempt the login user with Defaults:<user> !requiretty")
	// Synthetic: no doas build prints this; the sudoers advice must not reach a doas user.
	assert.EqualError(t, verifyError(doas, "doas: you must have a tty\n"),
		"could not establish connection: doas requires a terminal, which a scan does not have")
	assert.EqualError(t, verifyError(doas, "doas: Operation not permitted\n"),
		"could not establish connection: doas: Operation not permitted\n")
}

func TestSSHProviderError(t *testing.T) {
	_, err := NewConnection(0, &inventory.Config{Type: shared.Type_Local.String(), Host: "example.local"}, &inventory.Asset{})
	assert.Equal(t, "provider type does not match", err.Error())
}

func TestSSHAuthError(t *testing.T) {
	_, err := NewConnection(0, &inventory.Config{Type: shared.Type_SSH.String(), Host: "example.local"}, &inventory.Asset{})
	assert.True(t,
		// local testing if ssh agent is available
		err.Error() == "dial tcp: lookup example.local: no such host" ||
			// local testing without ssh agent
			err.Error() == "no authentication method defined")
}

// helper to start a fake SSH server with a custom banner
func startMockSSHServer(t *testing.T, banner string) (addr string, closeFn func()) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.Nil(t, err)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// simulate SSH banner
		_, _ = conn.Write([]byte(banner + "\r\n"))
	}()

	return ln.Addr().String(), func() { ln.Close() }
}

func TestServerSupportsHybridKEX(t *testing.T) {
	tests := []struct {
		name         string
		banner       string
		expectHybrid bool
	}{
		{
			name:         "OpenSSH 9.9 detected",
			banner:       "SSH-2.0-OpenSSH_9.9",
			expectHybrid: true,
		},
		{
			name:         "OpenSSH 9.7 (no hybrid)",
			banner:       "SSH-2.0-OpenSSH_9.7",
			expectHybrid: false,
		},
		{
			name:         "Non-OpenSSH server",
			banner:       "SSH-2.0-CustomSSH_1.0",
			expectHybrid: false,
		},
		{
			name:         "Malformed banner",
			banner:       "garbage",
			expectHybrid: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr, shutdown := startMockSSHServer(t, tt.banner)
			defer shutdown()

			got, err := serverSupportsHybridKEX(addr)
			require.Nil(t, err)
			assert.Equal(t, tt.expectHybrid, got)
		})
	}
}

func TestServerSupportsHybridKEX_ServerUnreachable(t *testing.T) {
	_, err := serverSupportsHybridKEX("127.0.0.1:9")
	require.NotNil(t, err)
}

func TestSSHConnectTimeout(t *testing.T) {
	t.Setenv("MONDOO_SSH_CONNECT_TIMEOUT", "")
	got, err := sshConnectTimeout(nil)
	require.NoError(t, err)
	assert.Equal(t, 30*time.Second, got)
	t.Setenv("MONDOO_SSH_CONNECT_TIMEOUT", "45s")
	got, err = sshConnectTimeout(nil)
	require.NoError(t, err)
	assert.Equal(t, 45*time.Second, got)
	got, err = sshConnectTimeout(map[string]string{"ssh_connect_timeout": "2m"})
	require.NoError(t, err)
	assert.Equal(t, 2*time.Minute, got)
	for _, value := range []string{"0", "0s", "-1s", "invalid"} {
		_, err := sshConnectTimeout(map[string]string{"ssh_connect_timeout": value})
		assert.Error(t, err, value)
	}
}

func TestServerSupportsHybridKEXDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	peer := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			peer <- conn
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = serverSupportsHybridKEXContext(ctx, ln.Addr().String())
	require.Error(t, err)
	assert.Less(t, time.Since(start), 2*time.Second)
	select {
	case conn := <-peer:
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		_, err := io.ReadAll(conn)
		assert.NoError(t, err, "the timed-out probe must close its socket")
	case <-time.After(time.Second):
		t.Fatal("probe did not connect")
	}
}

func startupSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(key)
	require.NoError(t, err)
	return signer
}

func TestDialSSHContextDeadline(t *testing.T) {
	for _, authStalls := range []bool{false, true} {
		name := "handshake"
		if authStalls {
			name = "authentication"
		}
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer ln.Close()
			peer := make(chan net.Conn, 1)
			release := make(chan struct{})
			defer close(release)
			signer := startupSigner(t)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				peer <- conn
				if authStalls {
					cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
						<-release
						return nil, nil
					}}
					cfg.AddHostKey(signer)
					server, _, _, _ := ssh.NewServerConn(conn, cfg)
					if server != nil {
						server.Close()
					}
				} else {
					_, _ = io.WriteString(conn, "SSH-2.0-stalled-peer\r\n")
					<-release
				}
				conn.Close()
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			started := time.Now()
			client, err := dialSSHContext(ctx, ln.Addr().String(), &ssh.ClientConfig{
				User: "test", Auth: []ssh.AuthMethod{ssh.Password("test")}, HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			})
			require.Error(t, err)
			assert.Nil(t, client)
			assert.Less(t, time.Since(started), 2*time.Second)
			select {
			case conn := <-peer:
				conn.Close()
			case <-time.After(time.Second):
				t.Fatal("client did not connect")
			}
		})
	}
}

func TestDialSSHContextClearsStartupDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	signer := startupSigner(t)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(signer)
		server, channels, requests, err := ssh.NewServerConn(conn, cfg)
		if err != nil {
			return
		}
		defer server.Close()
		go func() {
			for channel := range channels {
				_ = channel.Reject(ssh.UnknownChannelType, "unused")
			}
		}()
		for req := range requests {
			_ = req.Reply(req.Type == "ping", nil)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	client, err := dialSSHContext(ctx, ln.Addr().String(), &ssh.ClientConfig{User: "test", HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	require.NoError(t, err)
	defer client.Close()
	cancel()
	// Cancellation after establishment must not close the retained transport.
	ok, _, err := client.SendRequest("ping", true, nil)
	require.NoError(t, err)
	assert.True(t, ok)
	client.Close()
	select {
	case <-serverDone:
	case <-time.After(time.Second):
		t.Fatal("SSH fixture did not stop")
	}
}

func TestDialSSHContextCancellation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := dialSSHContext(ctx, ln.Addr().String(), &ssh.ClientConfig{User: "test", HostKeyCallback: ssh.InsecureIgnoreHostKey()})
		done <- err
	}()
	select {
	case conn := <-accepted:
		defer conn.Close()
	case <-time.After(time.Second):
		t.Fatal("client did not connect")
	}
	cancel()
	select {
	case err := <-done:
		assert.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("cancelled handshake did not return")
	}
}

// commandSSHClient speaks real SSH while the handler controls process lifetime.
func commandSSHClient(t *testing.T, handler func(ssh.Channel, string, <-chan struct{})) *ssh.Client {
	t.Helper()
	return commandSSHClientSignals(t, nil, handler)
}

// commandSSHClientSignals also sends the name of every signal request a session
// receives to signals (when not nil), before the session's channel closes.
func commandSSHClientSignals(t *testing.T, signals chan<- string, handler func(ssh.Channel, string, <-chan struct{})) *ssh.Client {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	signer := startupSigner(t)
	var peerMu sync.Mutex
	var peer net.Conn
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		peerMu.Lock()
		peer = conn
		peerMu.Unlock()
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(signer)
		server, channels, requests, err := ssh.NewServerConn(conn, cfg)
		if err != nil {
			conn.Close()
			return
		}
		defer server.Close()
		go ssh.DiscardRequests(requests)
		for offered := range channels {
			channel, requests, err := offered.Accept()
			if err != nil {
				continue
			}
			go func() {
				closed := make(chan struct{})
				defer close(closed)
				for req := range requests {
					if req.Type == "signal" && signals != nil {
						var payload struct{ Signal string }
						_ = ssh.Unmarshal(req.Payload, &payload)
						signals <- payload.Signal
						continue
					}
					if req.Type != "exec" {
						_ = req.Reply(false, nil)
						continue
					}
					var payload struct{ Command string }
					_ = ssh.Unmarshal(req.Payload, &payload)
					_ = req.Reply(true, nil)
					go handler(channel, payload.Command, closed)
				}
			}()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	client, err := dialSSHContext(ctx, ln.Addr().String(), &ssh.ClientConfig{User: "test", HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Close()
		ln.Close()
		peerMu.Lock()
		if peer != nil {
			peer.Close()
		}
		peerMu.Unlock()
	})
	return client
}
func TestSSHCommandCancellation(t *testing.T) {
	stopped := make(chan struct{})
	client := commandSSHClient(t, func(channel ssh.Channel, command string, closed <-chan struct{}) {
		defer channel.Close()
		if command == "hang" {
			select {
			case <-closed:
				close(stopped)
			case <-time.After(5 * time.Second):
			}
			return
		}
		_, _ = io.WriteString(channel, "ready")
		_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
	})
	conn := &Connection{SSHClient: client}
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Millisecond)
	defer cancel()
	_, err := conn.RunCommandContext(ctx, "hang")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("cancelled SSH channel remained open")
	}
	res, err := conn.RunCommand("ready")
	require.NoError(t, err)
	got, err := io.ReadAll(res.Stdout)
	require.NoError(t, err)
	assert.Equal(t, "ready", string(got))
}
func TestSSHCommandCancellationAsksTheServerToEndTheCommand(t *testing.T) {
	signals := make(chan string, 4)
	seen := make(chan []string, 1)
	client := commandSSHClientSignals(t, signals, func(channel ssh.Channel, _ string, closed <-chan struct{}) {
		defer channel.Close()
		select {
		case <-closed:
			// the session's requests are handled in order: a signal sent
			// before the close is queued by now
			var got []string
			for len(signals) > 0 {
				got = append(got, <-signals)
			}
			seen <- got
		case <-time.After(5 * time.Second):
		}
	})
	conn := &Connection{SSHClient: client}
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Millisecond)
	defer cancel()
	_, err := conn.RunCommandContext(ctx, "hang")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	select {
	case got := <-seen:
		assert.Equal(t, []string{"TERM"}, got, "the signal arrives before the channel closes")
	case <-time.After(2 * time.Second):
		t.Fatal("the session was never closed")
	}
}

// A deadline marked for the run only must not give up on a session that is slow
// to open: that would close the client every other command shares.
func TestSSHRunOnlyDeadlineKeepsTheClientWhenTheSessionIsSlow(t *testing.T) {
	client := commandSSHClient(t, func(channel ssh.Channel, _ string, closed <-chan struct{}) {
		defer channel.Close()
		_, _ = io.WriteString(channel, "ready")
		_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
	})
	conn := &Connection{SSHClient: client}
	ctx, cancel := context.WithTimeout(shared.WithRunOnlyCancel(context.Background()), time.Nanosecond)
	defer cancel()
	time.Sleep(time.Millisecond) // the deadline has passed before the session opens
	session, err := conn.newSessionContext(ctx)
	require.NoError(t, err, "opened under the command budget")
	conn.closeSession(session)

	res, err := conn.RunCommand("ready")
	require.NoError(t, err, "the client is still usable")
	got, _ := io.ReadAll(res.Stdout)
	assert.Equal(t, "ready", string(got))
}

func TestSSHCommandOutputLimit(t *testing.T) {
	t.Setenv("MONDOO_COMMAND_OUTPUT_LIMIT", "32")
	client := commandSSHClient(t, func(channel ssh.Channel, _ string, _ <-chan struct{}) {
		defer channel.Close()
		_, _ = channel.Write(make([]byte, 4096))
		_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
	})
	conn := &Connection{SSHClient: client}
	_, err := conn.RunCommand("large-output")
	assert.ErrorIs(t, err, shared.ErrCommandOutputLimit)
}

// refusingSudo answers like sudo on a host with `Defaults requiretty`, which
// rejects every command run without a terminal.
func refusingSudo(command string) (*shared.Command, error) {
	res := &shared.Command{Command: command, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}
	if strings.Contains(command, "sudo ") {
		res.ExitStatus = 1
		res.Stderr = bytes.NewBufferString("sudo: sorry, you must have a tty to run sudo\n")
	}
	return res, nil
}

func TestCheckConnectionFailsWhenSudoRefuses(t *testing.T) {
	c := &Connection{conf: &inventory.Config{}, rawRunner: refusingSudo}
	c.Sudo = &inventory.Sudo{Active: true, Executable: "sudo"}

	err := c.checkConnection()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sudo requires a terminal")
}

func TestCheckConnectionWithoutSudo(t *testing.T) {
	c := &Connection{conf: &inventory.Config{}, rawRunner: refusingSudo}
	require.NoError(t, c.checkConnection())

	// without elevation a failed check is only logged: the files and
	// commands that do not need the check command still work
	failing := func(command string) (*shared.Command, error) {
		return &shared.Command{Command: command, ExitStatus: 127, Stdout: &bytes.Buffer{}, Stderr: bytes.NewBufferString("sh: echo: not found\n")}, nil
	}
	c = &Connection{conf: &inventory.Config{}, rawRunner: failing}
	require.NoError(t, c.checkConnection())
}

func TestCheckConnectionWithWorkingSudo(t *testing.T) {
	ok := func(command string) (*shared.Command, error) {
		return &shared.Command{Command: command, Stdout: bytes.NewBufferString("hi\n"), Stderr: &bytes.Buffer{}}, nil
	}
	c := &Connection{conf: &inventory.Config{}, rawRunner: ok}
	c.Sudo = &inventory.Sudo{Active: true, Executable: "sudo"}
	require.NoError(t, c.checkConnection())
}

// port.tls dials the target from the scanner at NetworkHost. Through an SSM
// session the configured host is the local proxy, so there is none.
func TestNetworkHost(t *testing.T) {
	tests := []struct {
		name   string
		conf   *inventory.Config
		want   string
		wantOk bool
	}{
		{"ipv4", &inventory.Config{Host: "192.0.2.10"}, "192.0.2.10", true},
		// New brackets an IPv6 host for the ssh dial
		{"bracketed ipv6", &inventory.Config{Host: "[2001:db8::10]"}, "2001:db8::10", true},
		{"hostname", &inventory.Config{Host: "web.example.com"}, "web.example.com", true},
		{"ssm session", &inventory.Config{Host: "localhost", Credentials: []*vault.Credential{{Type: vault.CredentialType_aws_ec2_ssm_session}}}, "", false},
		{"no host", &inventory.Config{}, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, ok := (&Connection{conf: tt.conf}).NetworkHost()
			assert.Equal(t, tt.wantOk, ok)
			assert.Equal(t, tt.want, host)
		})
	}
}

// failingInstanceConnect points the AWS SDK at an empty shared config and
// names a profile that isn't in it, so EC2 Instance Connect fails before any
// network call.
func failingInstanceConnect(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	require.NoError(t, os.WriteFile(cfg, nil, 0o600))
	t.Setenv("AWS_CONFIG_FILE", cfg)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", cfg)
	t.Setenv("SSH_AUTH_SOCK", "")
	return map[string]string{"profile": "does-not-exist", "region": "us-east-1", "instance": "i-0123456789abcdef0"}
}

// testPrivateKeyCredential returns a private key credential holding a new,
// unencrypted ed25519 key.
func testPrivateKeyCredential(t *testing.T) *vault.Credential {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	block, err := ssh.MarshalPrivateKey(key, "")
	require.NoError(t, err)
	return &vault.Credential{Type: vault.CredentialType_private_key, User: "ec2-user", Secret: pem.EncodeToMemory(block)}
}

func TestInstanceConnectFailureFallsThroughToOtherCredentials(t *testing.T) {
	ic := &vault.Credential{Type: vault.CredentialType_aws_ec2_instance_connect, User: "ec2-user"}
	key := testPrivateKeyCredential(t)

	for name, creds := range map[string][]*vault.Credential{
		"instance connect first": {ic, key},
		"instance connect last":  {key, ic},
	} {
		t.Run(name, func(t *testing.T) {
			conf := &inventory.Config{
				Host:        "203.0.113.10",
				Options:     failingInstanceConnect(t),
				Credentials: creds,
			}

			auths, _, skipped, err := prepareConnectionContext(context.Background(), conf)
			require.NoError(t, err)
			assert.Len(t, auths, 1)
			assert.ErrorContains(t, skipped, "EC2 Instance Connect")
			assert.ErrorContains(t, skipped, "does-not-exist")
			// the host is only rewritten when Instance Connect succeeds
			assert.Equal(t, "203.0.113.10", conf.Host)
		})
	}
}

func TestInstanceConnectFailureIsReturnedWhenNoOtherCredentialYieldsAKey(t *testing.T) {
	conf := &inventory.Config{
		Host:    "203.0.113.10",
		Options: failingInstanceConnect(t),
		Credentials: []*vault.Credential{
			{Type: vault.CredentialType_aws_ec2_instance_connect, User: "ec2-user"},
			// SSH_AUTH_SOCK is unset, so the agent yields no keys
			{Type: vault.CredentialType_ssh_agent, User: "ec2-user"},
		},
	}

	_, _, _, err := prepareConnectionContext(context.Background(), conf)
	require.ErrorContains(t, err, "does-not-exist")
}

func TestInstanceConnectFailureIsReturnedWhenItIsTheOnlyCredential(t *testing.T) {
	conf := &inventory.Config{
		Host:    "203.0.113.10",
		Options: failingInstanceConnect(t),
		Credentials: []*vault.Credential{
			{Type: vault.CredentialType_aws_ec2_instance_connect, User: "ec2-user"},
		},
	}

	_, _, _, err := prepareConnectionContext(context.Background(), conf)
	require.Error(t, err)
}

// withoutSsmPlugin hides the session-manager-plugin, so an SSM session fails
// before any AWS call.
func withoutSsmPlugin(t *testing.T) {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
}

// Synthetic: a host scanned from a machine without session-manager-plugin.
func TestSsmSessionFailureFallsThroughToOtherCredentials(t *testing.T) {
	withoutSsmPlugin(t)
	conf := &inventory.Config{
		Host:    "203.0.113.10",
		Port:    22,
		Options: failingInstanceConnect(t),
		Credentials: []*vault.Credential{
			testPrivateKeyCredential(t),
			{Type: vault.CredentialType_aws_ec2_ssm_session, User: "ec2-user"},
		},
	}

	auths, closers, skipped, err := prepareConnectionContext(context.Background(), conf)
	require.NoError(t, err)
	assert.Len(t, auths, 1)
	assert.Empty(t, closers)
	assert.ErrorContains(t, skipped, "Session Manager plugin is missing")
	// the endpoint is only moved to the local proxy when SSM succeeds
	assert.Equal(t, "203.0.113.10", conf.Host)
	assert.Equal(t, int32(22), conf.Port)
}

// Synthetic: neither AWS credential works; both reasons must be reported.
func TestInstanceConnectAndSsmSessionFailuresAreBothReturned(t *testing.T) {
	withoutSsmPlugin(t)
	conf := &inventory.Config{
		Host:    "203.0.113.10",
		Options: failingInstanceConnect(t),
		Credentials: []*vault.Credential{
			{Type: vault.CredentialType_aws_ec2_instance_connect, User: "ec2-user"},
			{Type: vault.CredentialType_aws_ec2_ssm_session, User: "ec2-user"},
		},
	}

	_, _, _, err := prepareConnectionContext(context.Background(), conf)
	require.ErrorContains(t, err, "EC2 Instance Connect")
	require.ErrorContains(t, err, "does-not-exist")
	require.ErrorContains(t, err, "Session Manager plugin is missing")
}

// Synthetic: Instance Connect fails, the remaining key is offered and the
// login fails; the error must still name the Instance Connect failure.
func TestEstablishClientConnectionReportsSkippedCredentials(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())

	conf := &inventory.Config{
		Host:    "127.0.0.1",
		Port:    int32(port),
		Options: failingInstanceConnect(t),
		Credentials: []*vault.Credential{
			{Type: vault.CredentialType_aws_ec2_instance_connect, User: "ec2-user"},
			testPrivateKeyCredential(t),
		},
	}

	_, _, err = establishClientConnectionContext(context.Background(), conf, ssh.InsecureIgnoreHostKey())
	require.ErrorContains(t, err, "connection refused")
	require.ErrorContains(t, err, "EC2 Instance Connect")
	require.ErrorContains(t, err, "does-not-exist")
}

// Synthetic: the scan is cancelled while an AWS credential is being set up;
// the cancellation is returned instead of falling through to the other keys.
func TestCancelledContextIsNotTreatedAsASkippedCredential(t *testing.T) {
	withoutSsmPlugin(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	for name, credType := range map[string]vault.CredentialType{
		"instance connect": vault.CredentialType_aws_ec2_instance_connect,
		"ssm session":      vault.CredentialType_aws_ec2_ssm_session,
	} {
		t.Run(name, func(t *testing.T) {
			conf := &inventory.Config{
				Host:    "203.0.113.10",
				Options: failingInstanceConnect(t),
				Credentials: []*vault.Credential{
					{Type: credType, User: "ec2-user"},
					testPrivateKeyCredential(t),
				},
			}

			_, _, _, err := prepareConnectionContext(ctx, conf)
			require.ErrorIs(t, err, context.Canceled)
		})
	}
}

// statRunner answers the stat dialect probe and every stat command with
// fixed output, as the cat file system sees them under --sudo.
type statRunner struct{ stat string }

func (r statRunner) RunCommand(command string) (*shared.Command, error) {
	out := r.stat
	if strings.HasSuffix(command, "uname -s") {
		out = "Linux\n"
	}
	return &shared.Command{Command: command, Stdout: bytes.NewBufferString(out), Stderr: &bytes.Buffer{}}, nil
}

// lstatFs is an empty file system whose Lstat reports one dangling symlink,
// the way the SFTP file system does: Stat of the link finds no target.
type lstatFs struct {
	afero.Fs
	link os.FileInfo
}

func (f lstatFs) Lstat(string) (os.FileInfo, error) { return f.link, nil }

type sftpLinkInfo struct{ os.FileInfo }

func (sftpLinkInfo) Name() string       { return "dangling-link" }
func (sftpLinkInfo) Size() int64        { return 19 }
func (sftpLinkInfo) Mode() os.FileMode  { return os.ModeSymlink | 0o777 }
func (sftpLinkInfo) ModTime() time.Time { return time.Time{} }
func (sftpLinkInfo) IsDir() bool        { return false }
func (sftpLinkInfo) Sys() any           { return &rawsftp.FileStat{UID: 1000, GID: 1000} }

// A dangling symlink is owned by whoever owns the link, as lstat reports it.
func TestFileInfoDanglingSymlinkOwner(t *testing.T) {
	t.Run("sudo, cat file system", func(t *testing.T) {
		// Measured: Ubuntu 27.04 daily 20261201 (uutils stat 0.12), 2026-12-10,
		// linuxStatScript under sudo for /srv/g05files/dangling-link ->
		// /nonexistent/target, owned root:root (stat -c "%u %g" prints 0 0).
		c := &Connection{Sudo: &inventory.Sudo{Active: true, Executable: "sudo"}}
		c.fs = cat.New(statRunner{stat: "1.19.a1ff.0.0.1796934568.1796934552.66306.unsupported for this operating system\n"})

		fi, err := c.FileInfo("/srv/g05files/dangling-link")
		require.NoError(t, err)
		assert.NotZero(t, fi.Mode.FileMode&os.ModeSymlink)
		assert.Equal(t, int64(19), fi.Size)
		assert.Equal(t, int64(0), fi.Uid)
		assert.Equal(t, int64(0), fi.Gid)
	})

	t.Run("sftp file system", func(t *testing.T) {
		// Synthetic: a link owned by uid/gid 1000 as the SFTP Lstat reports it; no target showed this.
		c := &Connection{fs: lstatFs{Fs: afero.NewMemMapFs(), link: sftpLinkInfo{}}}

		fi, err := c.FileInfo("/tmp/dangling-link")
		require.NoError(t, err)
		assert.Equal(t, int64(1000), fi.Uid)
		assert.Equal(t, int64(1000), fi.Gid)
	})
}
