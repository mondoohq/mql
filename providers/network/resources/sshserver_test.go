// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: github.com:22 on 2026-12-09, the "peer server KEXINIT proposal"
// of ssh -vv (OpenSSH, macOS) and its identification string.
var githubKexinit = [][]string{
	{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "kex-strict-s-v00@openssh.com"},
	{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"},
	{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-gcm@openssh.com", "aes256-ctr", "aes192-ctr", "aes128-ctr"},
	{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-gcm@openssh.com", "aes256-ctr", "aes192-ctr", "aes128-ctr"},
	{"hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512", "hmac-sha2-256"},
	{"hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512", "hmac-sha2-256"},
	{"none", "zlib@openssh.com"},
	{"none", "zlib@openssh.com"},
	{},
	{},
}

const githubBanner = "SSH-2.0-53fa68c0"

// kexinitPayload builds an SSH_MSG_KEXINIT payload from ten name-lists.
func kexinitPayload(lists [][]string) []byte {
	var b bytes.Buffer
	b.WriteByte(sshMsgKexinit)
	b.Write(make([]byte, 16)) // cookie
	for _, l := range lists {
		s := strings.Join(l, ",")
		_ = binary.Write(&b, binary.BigEndian, uint32(len(s)))
		b.WriteString(s)
	}
	b.WriteByte(0)           // first_kex_follows
	b.Write(make([]byte, 4)) // reserved
	return b.Bytes()
}

// sshPacket frames a payload as an unencrypted SSH binary packet (RFC 4253 6).
func sshPacket(payload []byte) []byte {
	padding := 8 - (5+len(payload))%8
	if padding < 4 {
		padding += 8
	}
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint32(1+len(payload)+padding))
	b.WriteByte(byte(padding))
	b.Write(payload)
	b.Write(make([]byte, padding))
	return b.Bytes()
}

// fakeSSHConn replays a server's output and records what the client writes.
type fakeSSHConn struct {
	io.Reader
	written bytes.Buffer
}

func (c *fakeSSHConn) Write(p []byte) (int, error) { return c.written.Write(p) }

func serverOutput(lines string, packet []byte) *fakeSSHConn {
	return &fakeSSHConn{Reader: io.MultiReader(strings.NewReader(lines), bytes.NewReader(packet))}
}

func TestReadSshKexinit(t *testing.T) {
	t.Run("github.com", func(t *testing.T) {
		// Synthetic packet framing around the measured github.com lists.
		conn := serverOutput(githubBanner+"\r\n", sshPacket(kexinitPayload(githubKexinit)))
		got, err := readSshKexinit(conn)
		require.NoError(t, err)
		assert.Equal(t, sshClientIdent, conn.written.String())
		assert.Equal(t, githubBanner, got.banner)
		assert.Equal(t, githubKexinit[0], got.kexAlgorithms)
		assert.Equal(t, githubKexinit[1], got.hostKeyAlgorithms)
		assert.Equal(t, githubKexinit[2], got.ciphersClientToServer)
		assert.Equal(t, githubKexinit[3], got.ciphersServerToClient)
		assert.Equal(t, githubKexinit[4], got.macsClientToServer)
		assert.Equal(t, githubKexinit[5], got.macsServerToClient)
	})

	t.Run("lines before the identification", func(t *testing.T) {
		// Synthetic: RFC 4253 4.2 lets a server send other lines first.
		conn := serverOutput("Welcome\r\nauthorized use only\r\nSSH-2.0-OpenSSH_9.9\r\n", sshPacket(kexinitPayload(githubKexinit)))
		got, err := readSshKexinit(conn)
		require.NoError(t, err)
		assert.Equal(t, "SSH-2.0-OpenSSH_9.9", got.banner)
	})

	t.Run("SSH 1.99 compatibility", func(t *testing.T) {
		// Synthetic: 1.99 announces SSH 2 support (RFC 4253 5.1).
		_, err := readSshKexinit(serverOutput("SSH-1.99-OpenSSH_3.9\n", sshPacket(kexinitPayload(githubKexinit))))
		require.NoError(t, err)
	})

	errCases := []struct {
		name   string
		lines  string
		packet []byte
	}{
		// Synthetic: SSH 1 only.
		{"SSH 1", "SSH-1.5-old\r\n", nil},
		// Synthetic: a listener that speaks another protocol.
		{"not SSH", strings.Repeat("220 smtp ready\r\n", sshMaxPreBannerLines+1), nil},
		// Synthetic: a packet length beyond RFC 4253 6.1.
		{"oversized packet", githubBanner + "\r\n", []byte{0x00, 0x01, 0x00, 0x00, 0x04}},
		// Synthetic: padding longer than the packet.
		{"padding past the packet", githubBanner + "\r\n", []byte{0x00, 0x00, 0x00, 0x08, 0x10}},
		// Synthetic: the connection closes mid-packet.
		{"truncated packet", githubBanner + "\r\n", sshPacket(kexinitPayload(githubKexinit))[:40]},
		// Synthetic: a first packet that is not a KEXINIT.
		{"not a KEXINIT", githubBanner + "\r\n", sshPacket([]byte{2, 0, 0, 0, 0})},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readSshKexinit(serverOutput(tc.lines, tc.packet))
			assert.Error(t, err)
		})
	}
}

func TestParseSshKexinit_Malformed(t *testing.T) {
	// Synthetic: every truncation of a valid payload inside its name-lists
	// is an error, never a panic.
	payload := kexinitPayload(githubKexinit)
	listsEnd := len(payload) - 5 - 8 // first_kex_follows, reserved, two empty language lists
	for i := range listsEnd {
		_, err := parseSshKexinit(payload[:i])
		assert.Error(t, err, "truncated at %d", i)
	}
}

func TestParseSshKexinit_EmptyLists(t *testing.T) {
	// Synthetic: an empty name-list is an empty list, not [""].
	lists := make([][]string, 10)
	got, err := parseSshKexinit(kexinitPayload(lists))
	require.NoError(t, err)
	assert.Equal(t, []string{}, got.macsServerToClient)
}

func TestMergeNameLists(t *testing.T) {
	// Synthetic: the server-to-client order first, then the names only the
	// other direction has.
	assert.Equal(t,
		[]any{"aes256-gcm@openssh.com", "aes128-ctr", "aes128-cbc"},
		mergeNameLists([]string{"aes256-gcm@openssh.com", "aes128-ctr"}, []string{"aes128-ctr", "aes128-cbc"}))
	assert.Equal(t, []any{}, mergeNameLists(nil, nil))
}

func TestParseSshTarget(t *testing.T) {
	cases := []struct {
		target string
		host   string
		port   int64
		hasErr bool
	}{
		{"github.com", "github.com", 22, false},
		{"github.com:2222", "github.com", 2222, false},
		{"ssh://github.com:22", "github.com", 22, false},
		{"[2001:db8::1]:2200", "2001:db8::1", 2200, false},
		{"2001:db8::1", "2001:db8::1", 22, false},
		{"github.com:ssh", "", 0, true},
		{"github.com:70000", "", 0, true},
		{"", "", 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.target, func(t *testing.T) {
			// Synthetic: the target forms a user writes.
			host, port, err := parseSshTarget(tc.target)
			if tc.hasErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.host, host)
			assert.Equal(t, tc.port, port)
		})
	}
}
