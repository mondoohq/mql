// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Measured: postgres:18 (PostgreSQL 18.7, Debian 18.7-1.pgdg13+5, OpenSSL
// 3.5.9, arm64), 2026-12-09, pgTLSSettingsQuery run with psql as the postgres
// superuser after ALTER SYSTEM set every TLS setting away from its default.
// `openssl s_client -starttls postgres -groups X25519MLKEM768` negotiated
// X25519MLKEM768 with TLS_AES_256_GCM_SHA384 against this server.
var measuredPg18TLSRows = [][]any{
	{"ssl_ciphers", "HIGH:!aNULL:!3DES"},
	{"ssl_groups", "X25519MLKEM768:X25519:prime256v1"},
	{"ssl_library", "OpenSSL"},
	{"ssl_max_protocol_version", "TLSv1.3"},
	{"ssl_min_protocol_version", "TLSv1.3"},
	{"ssl_prefer_server_ciphers", "off"},
	{"ssl_tls13_ciphers", "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"},
}

func TestPgTLSSettingsPg18(t *testing.T) {
	values, err := readPgTLSRows(&fakePgRows{rows: measuredPg18TLSRows})
	require.NoError(t, err)
	s := &pgTLSSettings{values: values, versionNum: 180007, canReadAll: true}

	v, err := s.get("ssl_min_protocol_version", pgVersion12)
	require.NoError(t, err)
	assert.Equal(t, "TLSv1.3", v)
	v, err = s.get("ssl_ciphers", 0)
	require.NoError(t, err)
	assert.Equal(t, "HIGH:!aNULL:!3DES", v)

	groups, err := s.groups()
	require.NoError(t, err)
	assert.Equal(t, []any{"X25519MLKEM768", "X25519", "prime256v1"}, groups)

	v, err = s.get("ssl_tls13_ciphers", pgVersion18)
	require.NoError(t, err)
	assert.Equal(t, []any{"TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"}, splitOpenSSLList(v))
}

// Measured: postgres:17 (PostgreSQL 17.12, Debian 17.12-1.pgdg13+1), 2026-12-09,
// with ssl_ecdh_curve = 'secp384r1'. Before 18 pg_settings has no ssl_groups
// row, so the groups come from ssl_ecdh_curve.
func TestPgTLSSettingsGroupsBeforePg18(t *testing.T) {
	s := &pgTLSSettings{
		values:     map[string]string{"ssl_ecdh_curve": "secp384r1", "ssl_ciphers": "HIGH:MEDIUM:+3DES:!aNULL"},
		versionNum: 170012,
		canReadAll: true,
	}
	groups, err := s.groups()
	require.NoError(t, err)
	assert.Equal(t, []any{"secp384r1"}, groups)

	_, err = s.get("ssl_tls13_ciphers", pgVersion18)
	assert.True(t, errors.Is(err, llx.ErrNotApplicable), "want NotApplicable, got %v", err)
}

// Measured: postgres:11 (PostgreSQL 11), 2026-12-09: pg_settings has no
// ssl_min_protocol_version, ssl_max_protocol_version or ssl_library row.
func TestPgTLSSettingsBeforePg12(t *testing.T) {
	s := &pgTLSSettings{values: map[string]string{"ssl_ciphers": "HIGH:MEDIUM:+3DES:!aNULL"}, versionNum: 110022, canReadAll: true}
	for _, name := range []string{"ssl_min_protocol_version", "ssl_max_protocol_version", "ssl_library"} {
		_, err := s.get(name, pgVersion12)
		assert.True(t, errors.Is(err, llx.ErrNotApplicable), "%s: want NotApplicable, got %v", name, err)
	}
}

// Measured: postgres:18 and 11, 2026-12-09, as a login role without superuser
// or pg_read_all_settings: pg_settings leaves out ssl_ciphers, ssl_groups,
// ssl_tls13_ciphers and the protocol versions, but shows ssl_library and
// ssl_prefer_server_ciphers.
func TestPgTLSSettingsHiddenIsForbidden(t *testing.T) {
	s := &pgTLSSettings{
		values:     map[string]string{"ssl_library": "OpenSSL", "ssl_prefer_server_ciphers": "on"},
		versionNum: 180007,
	}
	_, err := s.get("ssl_ciphers", 0)
	assert.True(t, errors.Is(err, llx.ErrForbidden), "want Forbidden, got %v", err)
	_, err = s.groups()
	assert.True(t, errors.Is(err, llx.ErrForbidden), "want Forbidden, got %v", err)

	v, err := s.get("ssl_library", pgVersion12)
	require.NoError(t, err)
	assert.Equal(t, "OpenSSL", v)
}

// Synthetic: a superuser session missing a row the server should have is an
// unclassified error, never Forbidden; no target showed this.
func TestPgTLSSettingsMissingRowForSuperuser(t *testing.T) {
	s := &pgTLSSettings{values: map[string]string{}, versionNum: 180007, canReadAll: true}
	_, err := s.get("ssl_ciphers", 0)
	require.Error(t, err)
	assert.False(t, errors.Is(err, llx.ErrForbidden))
}

func TestSplitOpenSSLList(t *testing.T) {
	// Measured: the PostgreSQL 18 default of ssl_tls13_ciphers is empty.
	assert.Equal(t, []any{}, splitOpenSSLList(""))
	// Synthetic: stray separators and spaces are dropped.
	assert.Equal(t, []any{"X25519", "prime256v1"}, splitOpenSSLList(" X25519::prime256v1:"))
}
