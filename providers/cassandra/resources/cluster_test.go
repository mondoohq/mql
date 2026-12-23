// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"reflect"
	"testing"

	"go.mondoo.com/mql/llx"
)

func checkRaw(t *testing.T, args map[string]*llx.RawData, field string, want any) {
	t.Helper()
	got, ok := args[field]
	if !ok {
		t.Errorf("%s: not set", field)
		return
	}
	if want == nil {
		if got.Value != nil {
			t.Errorf("%s = %#v, want null", field, got.Value)
		}
		return
	}
	if !reflect.DeepEqual(got.Value, want) {
		t.Errorf("%s = %#v, want %#v", field, got.Value, want)
	}
}

func TestEncryptionSettings(t *testing.T) {
	tests := []struct {
		name     string
		settings map[string]string
		want     map[string]any
	}{
		{
			// Measured: cassandra:5.0 image (5.0.9), 2026-12-09, client TLS
			// optional with explicit accepted_protocols and cipher_suites,
			// internode mTLS on TLSv1.3 only.
			name: "5.0 dotted names",
			settings: map[string]string{
				"client_encryption_options.accepted_protocols":             "[TLSv1.3, TLSv1.2]",
				"client_encryption_options.cipher_suites":                  "[TLS_AES_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384]",
				"client_encryption_options.enabled":                        "true",
				"client_encryption_options.optional":                       "true",
				"client_encryption_options.protocol":                       "null",
				"client_encryption_options.require_client_auth":            "true",
				"client_encryption_options.require_endpoint_verification":  "false",
				"server_encryption_options.accepted_protocols":             "[TLSv1.3]",
				"server_encryption_options.cipher_suites":                  "[TLS_AES_128_GCM_SHA256]",
				"server_encryption_options.optional":                       "false",
				"server_encryption_options.protocol":                       "null",
				"server_encryption_options.require_client_auth":            "true",
				"server_encryption_options.require_endpoint_verification":  "true",
				"server_encryption_options_cipher_suites":                  "[TLS_AES_128_GCM_SHA256]",
				"server_encryption_options_client_auth":                    "true",
				"server_encryption_options_endpoint_verification":          "true",
				"server_encryption_options_optional":                       "false",
				"server_encryption_options_protocol":                       "[TLSv1.3]",
				"server_encryption_options.internode_encryption":           "all",
				"server_encryption_options_internode_encryption":           "all",
				"client_encryption_options.ssl_context_factory.class_name": "org.apache.cassandra.security.DefaultSslContextFactory",
			},
			want: map[string]any{
				"clientEncryptionProtocol":                       "",
				"clientEncryptionAcceptedProtocols":              []any{"TLSv1.3", "TLSv1.2"},
				"clientEncryptionCipherSuites":                   []any{"TLS_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"},
				"clientEncryptionOptional":                       true,
				"clientEncryptionRequireClientAuth":              "true",
				"clientEncryptionRequireEndpointVerification":    false,
				"internodeEncryptionProtocol":                    "",
				"internodeEncryptionAcceptedProtocols":           []any{"TLSv1.3"},
				"internodeEncryptionCipherSuites":                []any{"TLS_AES_128_GCM_SHA256"},
				"internodeEncryptionOptional":                    false,
				"internodeEncryptionRequireClientAuth":           "true",
				"internodeEncryptionRequireEndpointVerification": true,
			},
		},
		{
			// Measured: cassandra:4.0 image (4.0.21), 2026-12-09. Internode
			// configured with protocol TLSv1.2 and accepted_protocols
			// [TLSv1.2, TLSv1.3]; client with protocol TLS and no
			// accepted_protocols, which 4.0 reports as the versions in effect.
			name: "4.0 underscore names",
			settings: map[string]string{
				"client_encryption_options_algorithm":             "null",
				"client_encryption_options_cipher_suites":         "[TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384]",
				"client_encryption_options_client_auth":           "false",
				"client_encryption_options_enabled":               "true",
				"client_encryption_options_endpoint_verification": "false",
				"client_encryption_options_optional":              "true",
				"client_encryption_options_protocol":              "[TLSv1.3, TLSv1.2]",
				"server_encryption_options_algorithm":             "null",
				"server_encryption_options_cipher_suites":         "[TLS_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256]",
				"server_encryption_options_client_auth":           "true",
				"server_encryption_options_enabled":               "true",
				"server_encryption_options_endpoint_verification": "true",
				"server_encryption_options_internode_encryption":  "all",
				"server_encryption_options_optional":              "false",
				"server_encryption_options_protocol":              "[TLSv1.2, TLSv1.3]",
			},
			want: map[string]any{
				"clientEncryptionProtocol":                       "",
				"clientEncryptionAcceptedProtocols":              []any{"TLSv1.3", "TLSv1.2"},
				"clientEncryptionCipherSuites":                   []any{"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"},
				"clientEncryptionOptional":                       true,
				"clientEncryptionRequireClientAuth":              "false",
				"clientEncryptionRequireEndpointVerification":    false,
				"internodeEncryptionProtocol":                    "",
				"internodeEncryptionAcceptedProtocols":           []any{"TLSv1.2", "TLSv1.3"},
				"internodeEncryptionCipherSuites":                []any{"TLS_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
				"internodeEncryptionOptional":                    false,
				"internodeEncryptionRequireClientAuth":           "true",
				"internodeEncryptionRequireEndpointVerification": true,
			},
		},
		{
			// Measured: cassandra:5.0 image (5.0.9) default config, 2026-12-09. TLS
			// off: lists unset (null, not empty), booleans reported.
			name: "5.0 defaults",
			settings: map[string]string{
				"client_encryption_options.accepted_protocols":            "null",
				"client_encryption_options.cipher_suites":                 "null",
				"client_encryption_options.optional":                      "false",
				"client_encryption_options.protocol":                      "null",
				"client_encryption_options.require_client_auth":           "false",
				"client_encryption_options.require_endpoint_verification": "false",
				"server_encryption_options.accepted_protocols":            "null",
				"server_encryption_options.cipher_suites":                 "null",
				"server_encryption_options.optional":                      "false",
				"server_encryption_options.protocol":                      "null",
				"server_encryption_options.require_client_auth":           "false",
				"server_encryption_options.require_endpoint_verification": "false",
				"server_encryption_options_cipher_suites":                 "null",
				"server_encryption_options_protocol":                      "null",
			},
			want: map[string]any{
				"clientEncryptionProtocol":                       "",
				"clientEncryptionAcceptedProtocols":              nil,
				"clientEncryptionCipherSuites":                   nil,
				"clientEncryptionOptional":                       false,
				"clientEncryptionRequireClientAuth":              "false",
				"internodeEncryptionAcceptedProtocols":           nil,
				"internodeEncryptionCipherSuites":                nil,
				"internodeEncryptionRequireEndpointVerification": false,
			},
		},
		{
			// Measured: cassandra:5.0 image (5.0.9) default config with only
			// client protocol: TLSv1.2 set, 2026-12-09. Cassandra reports the
			// single version as the accepted protocols.
			name: "5.0 protocol only",
			settings: map[string]string{
				"client_encryption_options.accepted_protocols": "[TLSv1.2]",
				"client_encryption_options.protocol":           "TLSv1.2",
				"server_encryption_options.accepted_protocols": "null",
				"server_encryption_options.protocol":           "null",
				"server_encryption_options_protocol":           "null",
			},
			want: map[string]any{
				"clientEncryptionProtocol":             "TLSv1.2",
				"clientEncryptionAcceptedProtocols":    []any{"TLSv1.2"},
				"internodeEncryptionProtocol":          "",
				"internodeEncryptionAcceptedProtocols": nil,
			},
		},
		{
			// Synthetic: the "optional" client auth value of releases after
			// 5.0; no target showed this.
			name: "optional client auth",
			settings: map[string]string{
				"client_encryption_options.require_client_auth": "optional",
			},
			want: map[string]any{
				"clientEncryptionRequireClientAuth": "optional",
			},
		},
		{
			// Synthetic: settings table not readable or option absent; no
			// target showed this.
			name:     "absent",
			settings: map[string]string{},
			want: map[string]any{
				"clientEncryptionProtocol":                       "",
				"clientEncryptionAcceptedProtocols":              nil,
				"clientEncryptionCipherSuites":                   nil,
				"clientEncryptionOptional":                       nil,
				"clientEncryptionRequireClientAuth":              "",
				"clientEncryptionRequireEndpointVerification":    nil,
				"internodeEncryptionOptional":                    nil,
				"internodeEncryptionRequireEndpointVerification": nil,
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := encryptionSettings(tc.settings)
			if len(args) != 12 {
				t.Errorf("got %d fields, want 12", len(args))
			}
			for field, want := range tc.want {
				checkRaw(t, args, field, want)
			}
		})
	}
}

func TestSettingList(t *testing.T) {
	// Synthetic: an empty Java list and a malformed boolean; no target showed
	// these.
	got := settingList(map[string]string{"x": "[]"}, "x")
	if v, ok := got.Value.([]any); !ok || len(v) != 0 {
		t.Errorf("settingList([]) = %#v, want empty list", got.Value)
	}
	if got := settingBool(map[string]string{"x": "maybe"}, "x"); got.Value != nil {
		t.Errorf("settingBool(maybe) = %#v, want null", got.Value)
	}
}

func TestDataEncryptionSettings(t *testing.T) {
	tests := []struct {
		name     string
		settings map[string]string
		want     map[string]any
	}{
		{
			// Measured: cassandra:5.0 image (5.0.9), 2026-12-09, transparent
			// data encryption enabled with a 256-bit AES key "prod:2" in a
			// JCEKS keystore.
			name: "5.0 enabled",
			settings: map[string]string{
				"transparent_data_encryption_options.chunk_length_kb":         "64",
				"transparent_data_encryption_options.cipher":                  "AES/CBC/PKCS5Padding",
				"transparent_data_encryption_options.enabled":                 "true",
				"transparent_data_encryption_options.iv_length":               "16",
				"transparent_data_encryption_options.key_alias":               "prod:2",
				"transparent_data_encryption_options.key_provider.class_name": "org.apache.cassandra.security.JKSKeyProvider",
				"transparent_data_encryption_options.key_provider.parameters": "{keystore_password=<REDACTED>, keystore=/etc/cassandra/.keystore, store_type=JCEKS, key_password=<REDACTED>}",
				"transparent_data_encryption_options_chunk_length_kb":         "64",
				"transparent_data_encryption_options_cipher":                  "AES/CBC/PKCS5Padding",
				"transparent_data_encryption_options_enabled":                 "true",
				"transparent_data_encryption_options_iv_length":               "16",
			},
			want: map[string]any{
				"transparentDataEncryptionEnabled":     true,
				"transparentDataEncryptionCipher":      "AES/CBC/PKCS5Padding",
				"transparentDataEncryptionIvLength":    int64(16),
				"transparentDataEncryptionKeyAlias":    "prod:2",
				"transparentDataEncryptionKeyProvider": "org.apache.cassandra.security.JKSKeyProvider",
			},
		},
		{
			// Measured: cassandra:4.0 image, 2026-12-09, stock configuration.
			// 4.0 reports only the underscore names and no key alias or provider.
			name: "4.0 stock",
			settings: map[string]string{
				"transparent_data_encryption_options_chunk_length_kb": "64",
				"transparent_data_encryption_options_cipher":          "AES/CBC/PKCS5Padding",
				"transparent_data_encryption_options_enabled":         "false",
				"transparent_data_encryption_options_iv_length":       "16",
			},
			want: map[string]any{
				"transparentDataEncryptionEnabled":     false,
				"transparentDataEncryptionCipher":      "AES/CBC/PKCS5Padding",
				"transparentDataEncryptionIvLength":    int64(16),
				"transparentDataEncryptionKeyAlias":    "",
				"transparentDataEncryptionKeyProvider": "",
			},
		},
		{
			// Synthetic: a dotted name set to null falls back to the
			// underscore name; no target showed this.
			name: "dotted null falls back",
			settings: map[string]string{
				"transparent_data_encryption_options.cipher":    "null",
				"transparent_data_encryption_options_cipher":    "AES/CTR/NoPadding",
				"transparent_data_encryption_options.iv_length": "null",
			},
			want: map[string]any{
				"transparentDataEncryptionCipher":   "AES/CTR/NoPadding",
				"transparentDataEncryptionIvLength": nil,
				"transparentDataEncryptionEnabled":  nil,
			},
		},
		{
			// Synthetic: no transparent_data_encryption_options settings at
			// all; no target showed this.
			name:     "absent",
			settings: map[string]string{},
			want: map[string]any{
				"transparentDataEncryptionEnabled":     nil,
				"transparentDataEncryptionCipher":      "",
				"transparentDataEncryptionIvLength":    nil,
				"transparentDataEncryptionKeyAlias":    "",
				"transparentDataEncryptionKeyProvider": "",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := dataEncryptionSettings(tc.settings)
			if len(args) != 5 {
				t.Errorf("got %d fields, want 5", len(args))
			}
			for field, want := range tc.want {
				checkRaw(t, args, field, want)
			}
		})
	}
}

func TestListenSettings(t *testing.T) {
	// Measured: cassandra:5 container (5.0), 2026-12-22.
	args := listenSettings(map[string]string{
		"broadcast_rpc_address": "172.17.0.4", "listen_address": "172.17.0.4", "native_transport_port": "9042",
		"native_transport_port_ssl": "null", "rpc_address": "0.0.0.0", "rpc_interface": "null",
	})
	checkRaw(t, args, "nativeTransportAddress", "0.0.0.0")
	checkRaw(t, args, "nativeTransportPort", int64(9042))

	// Synthetic: a node bound by interface name, which leaves rpc_address
	// unset; no target showed this.
	args = listenSettings(map[string]string{"rpc_address": "null", "rpc_interface": "eth1", "native_transport_port": "9142"})
	checkRaw(t, args, "nativeTransportAddress", nil)
	checkRaw(t, args, "nativeTransportPort", int64(9142))
}

func TestSettingInt(t *testing.T) {
	// Synthetic: a malformed integer; no target showed this.
	if got := settingInt(map[string]string{"x": "16 bytes"}, "x"); got.Value != nil {
		t.Errorf("settingInt(16 bytes) = %#v, want null", got.Value)
	}
}

func TestNodeID(t *testing.T) {
	// Synthetic: two peers without a host id, written into system.peers_v2 of a
	// Cassandra 5.0.9 node, where both nodes came back as the first one.
	a, b := nodeID("c", "", "10.0.0.1"), nodeID("c", "", "10.0.0.2")
	if a == b {
		t.Errorf("two peers without a host id share the id %q", a)
	}
	if got := nodeID("c", "881874cb", "10.0.0.1"); got != "c/node/881874cb" {
		t.Errorf("nodeID with a host id = %q", got)
	}
}
