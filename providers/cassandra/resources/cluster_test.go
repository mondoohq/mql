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
