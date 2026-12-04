// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"reflect"
	"testing"
)

// Values from SHOW ALL REPLICAS STATUS on MariaDB 10.11 with a connection that
// presents a client certificate.
func TestMariadbChannelTLSMaterial(t *testing.T) {
	ch := mariadbChannelFromStatus(map[string]string{
		"Connection_name":               "secure",
		"Master_Host":                   "primary.example.com",
		"Master_SSL_Allowed":            "Yes",
		"Master_SSL_Verify_Server_Cert": "Yes",
		"Master_SSL_CA_File":            "/etc/mysql/ssl/ca.pem",
		"Master_SSL_Cert":               "/etc/mysql/ssl/client-cert.pem",
		"Master_SSL_Key":                "/etc/mysql/ssl/client-key.pem",
		"Master_SSL_Cipher":             "ECDHE-RSA-AES256-GCM-SHA384",
	})
	want := replicationChannelRow{
		channel:             "secure",
		host:                "primary.example.com",
		sslAllowed:          true,
		sslVerifyServerCert: true,
		sslCipher:           "ECDHE-RSA-AES256-GCM-SHA384",
		sslCert:             "/etc/mysql/ssl/client-cert.pem",
		sslKey:              "/etc/mysql/ssl/client-key.pem",
		sslCaFile:           "/etc/mysql/ssl/ca.pem",
	}
	if ch != want {
		t.Errorf("channel = %+v, want %+v", ch, want)
	}
}

func TestSplitCipherList(t *testing.T) {
	const sslSeps = ":, \t"
	tests := []struct {
		name       string
		value      string
		separators string
		want       []any
	}{
		// Measured: mysql:8.4, mysql:8.0 and mariadb:11, 2026-12-04. An unset
		// ssl_cipher and tls_ciphersuites read as NULL, so the value is empty.
		{"unset", "", sslSeps, []any{}},
		// Measured: mysql:8.0 started with
		// --ssl-cipher='ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384:!aNULL', 2026-12-04.
		{
			"configured ssl_cipher with a keyword",
			"ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384:!aNULL", sslSeps,
			[]any{"ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384", "!aNULL"},
		},
		// Measured: mysql:8.0 started with
		// --tls-ciphersuites='TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256', 2026-12-04.
		{
			"configured tls_ciphersuites",
			"TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256", ":",
			[]any{"TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"},
		},
		// Synthetic: a single entry; no target showed this.
		{"single", "TLS_AES_256_GCM_SHA384", ":", []any{"TLS_AES_256_GCM_SHA384"}},
		// Synthetic: OpenSSL also accepts commas and spaces between ssl_cipher
		// entries, and empty entries between doubled separators; no target showed this.
		{
			"mixed separators and whitespace",
			" HIGH, !aNULL::@STRENGTH ", sslSeps,
			[]any{"HIGH", "!aNULL", "@STRENGTH"},
		},
		// Synthetic: tls_ciphersuites splits on colons only, surrounding
		// whitespace trimmed; no target showed this.
		{
			"tls_ciphersuites whitespace",
			" TLS_AES_128_GCM_SHA256 : TLS_AES_256_GCM_SHA384 ", ":",
			[]any{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"},
		},
		// Synthetic: only separators; no target showed this.
		{"only separators", " : ", ":", []any{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := splitCipherList(tt.value, tt.separators)
			if got == nil || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("splitCipherList(%q) = %#v, want %#v", tt.value, got, tt.want)
			}
		})
	}
}
