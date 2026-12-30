// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net"
	"testing"

	"github.com/go-routeros/routeros/v3"
	"github.com/go-routeros/routeros/v3/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestIsUnknownCommandErr(t *testing.T) {
	// RouterOS returns this trap when a menu/command isn't available on the
	// device (e.g. /interface/wifi without the wifi package).
	assert.True(t, isUnknownCommandErr(errors.New("no such command prefix")))
	assert.True(t, isUnknownCommandErr(errors.New("from RouterOS: No Such Command")))

	assert.False(t, isUnknownCommandErr(nil))
	assert.False(t, isUnknownCommandErr(errors.New("connection refused")))
	assert.False(t, isUnknownCommandErr(errors.New("permission denied")))
}

// fakeClient is a rosClient that serves canned replies/errors per command and
// counts how many times Run is invoked, so tests can assert cache behavior.
type fakeClient struct {
	replies map[string]*routeros.Reply
	errs    map[string]error
	runs    map[string]int
}

func newFakeClient() *fakeClient {
	return &fakeClient{
		replies: map[string]*routeros.Reply{},
		errs:    map[string]error{},
		runs:    map[string]int{},
	}
}

func (f *fakeClient) Run(sentences ...string) (*routeros.Reply, error) {
	cmd := sentences[0]
	f.runs[cmd]++
	if err, ok := f.errs[cmd]; ok {
		return nil, err
	}
	return f.replies[cmd], nil
}

func (f *fakeClient) Close() error { return nil }

// reply builds a routeros.Reply whose sentences carry the given attribute maps.
func reply(rows ...map[string]string) *routeros.Reply {
	r := &routeros.Reply{}
	for _, row := range rows {
		r.Re = append(r.Re, &proto.Sentence{Map: row})
	}
	return r
}

func TestPrintCachesPerMenu(t *testing.T) {
	fake := newFakeClient()
	fake.replies["/interface/print"] = reply(
		map[string]string{"name": "ether1"},
		map[string]string{"name": "ether2"},
	)
	conn := &MikrotikConnection{client: fake}

	first, err := conn.Print("/interface")
	require.NoError(t, err)
	assert.Len(t, first, 2)
	assert.Equal(t, "ether1", first[0]["name"])

	// second call for the same menu must hit the cache, not the device
	second, err := conn.Print("/interface")
	require.NoError(t, err)
	assert.Equal(t, first, second)
	assert.Equal(t, 1, fake.runs["/interface/print"], "menu should only be fetched once")
}

func TestPrintCopiesRowsOutOfLibraryState(t *testing.T) {
	fake := newFakeClient()
	fake.replies["/ip/pool/print"] = reply(map[string]string{"name": "dhcp-pool"})
	conn := &MikrotikConnection{client: fake}

	rows, err := conn.Print("/ip/pool")
	require.NoError(t, err)
	// a caller mutating the returned map must not corrupt the cached copy
	rows[0]["name"] = "tampered"

	again, err := conn.Print("/ip/pool")
	require.NoError(t, err)
	assert.Equal(t, "dhcp-pool", again[0]["name"], "cache must be isolated from caller mutation")
}

func TestPrintPropagatesError(t *testing.T) {
	fake := newFakeClient()
	fake.errs["/user/print"] = errors.New("permission denied")
	conn := &MikrotikConnection{client: fake}

	_, err := conn.Print("/user")
	assert.Error(t, err)
	// a failed fetch must not be cached, so a retry re-issues the command
	_, _ = conn.Print("/user")
	assert.Equal(t, 2, fake.runs["/user/print"], "errors must not be cached")
}

func TestPrintOptionalDegradesOnUnknownCommand(t *testing.T) {
	fake := newFakeClient()
	fake.errs["/interface/wifi/print"] = errors.New("no such command prefix")
	conn := &MikrotikConnection{client: fake}

	rows, err := conn.PrintOptional("/interface/wifi")
	require.NoError(t, err, "an unsupported menu must degrade to empty, not error")
	assert.Empty(t, rows)
}

func TestPrintOptionalPropagatesRealError(t *testing.T) {
	fake := newFakeClient()
	fake.errs["/interface/wifi/print"] = errors.New("permission denied")
	conn := &MikrotikConnection{client: fake}

	_, err := conn.PrintOptional("/interface/wifi")
	assert.Error(t, err, "a genuine failure must still surface")
}

func TestPrintOne(t *testing.T) {
	fake := newFakeClient()
	fake.replies["/system/identity/print"] = reply(map[string]string{"name": "router-a"})
	fake.replies["/snmp/print"] = reply() // no records
	conn := &MikrotikConnection{client: fake}

	row, err := conn.PrintOne("/system/identity")
	require.NoError(t, err)
	assert.Equal(t, "router-a", row["name"])

	empty, err := conn.PrintOne("/snmp")
	require.NoError(t, err)
	assert.Empty(t, empty, "a menu with no records yields an empty map, not nil access")
}

func TestPrintOneOptional(t *testing.T) {
	fake := newFakeClient()
	fake.replies["/system/package/update/print"] = reply(
		map[string]string{"channel": "stable", "installed-version": "7.16.2"},
	)
	// a CHR build has no RouterBOARD bootloader menu at all
	fake.errs["/system/routerboard/settings/print"] = errors.New("from RouterOS: no such command prefix")
	conn := &MikrotikConnection{client: fake}

	row, err := conn.PrintOneOptional("/system/package/update")
	require.NoError(t, err)
	assert.Equal(t, "stable", row["channel"])

	// an absent menu yields an empty row, not an error, so the caller can
	// report the subsystem as absent rather than failing the query
	missing, err := conn.PrintOneOptional("/system/routerboard/settings")
	require.NoError(t, err)
	assert.Empty(t, missing)

	// a menu that exists but holds no records is also an empty row
	fake.replies["/container/config/print"] = reply()
	empty, err := conn.PrintOneOptional("/container/config")
	require.NoError(t, err)
	assert.Empty(t, empty)
}

func TestPrintOneOptionalPropagatesRealErrors(t *testing.T) {
	fake := newFakeClient()
	fake.errs["/ip/ssh/print"] = errors.New("from RouterOS: not enough permissions")
	conn := &MikrotikConnection{client: fake}

	_, err := conn.PrintOneOptional("/ip/ssh")
	// a permission failure must not be laundered into "the menu is absent",
	// which would report an unread setting as an absent subsystem
	require.Error(t, err)
}

// TestParseBoolOption pins the spellings an inventory may carry for a
// transport option.
func TestParseBoolOption(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"true", true}, {"True", true}, {"TRUE", true},
		{"yes", true}, {"Yes", true}, {"1", true}, {"on", true}, {" true ", true},
		{"", false}, {"false", false}, {"no", false}, {"0", false}, {"off", false},
	} {
		t.Run("accepts "+tc.in, func(t *testing.T) {
			got, err := parseBoolOption(OptionTLS, tc.in)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestResolveTransport pins which options reach the plaintext API. The
// RouterOS API sends the password in its first sentence, so the plaintext
// transport must be asked for by name and never be a fallback.
func TestResolveTransport(t *testing.T) {
	for _, tc := range []struct {
		name    string
		opts    map[string]string
		wantTLS bool
	}{
		{"no options", nil, true},
		{"unrelated option", map[string]string{"port": "8728"}, true},
		{"tls true", map[string]string{"tls": "yes"}, true},
		{"tls empty", map[string]string{"tls": ""}, true},
		{"plaintext false", map[string]string{"plaintext": "false"}, true},
		{"tls true, plaintext false", map[string]string{"tls": "true", "plaintext": "false"}, true},
		{"plaintext true", map[string]string{"plaintext": "true"}, false},
		{"tls false", map[string]string{"tls": "false"}, false},
		{"tls false, plaintext true", map[string]string{"tls": "off", "plaintext": "on"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveTransport(tc.opts)
			require.NoError(t, err)
			assert.Equal(t, tc.wantTLS, got)
		})
	}
}

// TestResolveTransportRejects keeps a contradictory or unrecognized option
// from being settled silently. Failing the connection is the safe direction:
// the user finds out, rather than getting a green scan over a transport they
// did not choose.
func TestResolveTransportRejects(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts map[string]string
		want string
	}{
		{"both transports", map[string]string{"tls": "true", "plaintext": "true"}, "contradict each other"},
		{"neither transport", map[string]string{"tls": "false", "plaintext": "false"}, "contradict each other"},
		{"unknown tls value", map[string]string{"tls": "ssl"}, "use true or false"},
		{"unknown plaintext value", map[string]string{"plaintext": "maybe"}, "use true or false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := resolveTransport(tc.opts)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestResolvePort(t *testing.T) {
	for _, tc := range []struct {
		name   string
		conf   *inventory.Config
		useTLS bool
		want   string
	}{
		{"tls default", &inventory.Config{}, true, DefaultAPISSLPort},
		{"plaintext default", &inventory.Config{}, false, DefaultAPIPort},
		{"target port", &inventory.Config{Port: 18729}, true, "18729"},
		{"port option wins", &inventory.Config{Port: 18729, Options: map[string]string{"port": "443"}}, true, "443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, resolvePort(tc.conf, tc.useTLS))
		})
	}
}

// firstBytesFrom accepts one connection on a local listener and returns what
// the client sent first. It never answers, so a TLS client fails its handshake
// and a RouterOS API client fails its login.
func firstBytesFrom(t *testing.T) (*inventory.Config, <-chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })

	got := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer conn.Close()
		buf := make([]byte, 512)
		n, _ := conn.Read(buf)
		got <- buf[:n]
	}()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	conf := &inventory.Config{
		Host:        "127.0.0.1",
		Options:     map[string]string{"port": port},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("admin", "hunter2-secret")},
	}
	return conf, got
}

// TestDefaultConnectionDoesNotSendPassword connects with no transport option
// to a server that never speaks TLS. The client has to open with a TLS
// handshake record (type 0x16) and must not put the login on the wire.
func TestDefaultConnectionDoesNotSendPassword(t *testing.T) {
	conf, got := firstBytesFrom(t)

	_, err := NewMikrotikConnection(1, &inventory.Asset{}, conf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--plaintext", "a failed TLS connection names the way to the plaintext API")

	sent := <-got
	require.NotEmpty(t, sent)
	assert.Equal(t, byte(0x16), sent[0], "the first record is a TLS handshake")
	assert.NotContains(t, string(sent), "hunter2-secret")
	assert.NotContains(t, string(sent), "/login")
}

// TestPlaintextConnectionSendsLogin is the counterpart: with the plaintext
// option the same server receives the RouterOS login sentence, password
// included. It shows that the server above would have seen the password had
// the default been plaintext.
func TestPlaintextConnectionSendsLogin(t *testing.T) {
	conf, got := firstBytesFrom(t)
	conf.Options[OptionPlaintext] = "true"

	_, err := NewMikrotikConnection(1, &inventory.Asset{}, conf)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "--plaintext")

	sent := string(<-got)
	assert.Contains(t, sent, "/login")
	assert.Contains(t, sent, "hunter2-secret")
}

// TestRunAfterCloseDoesNotPanic covers the nil client. A panic in a provider
// goroutine takes down the whole scan, not one query.
func TestRunAfterCloseDoesNotPanic(t *testing.T) {
	c := &MikrotikConnection{}
	assert.NotPanics(t, func() {
		_, err := c.Run("/system/resource/print")
		assert.Error(t, err)
	})
}
