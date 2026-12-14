// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"database/sql"
	"reflect"
	"testing"
	"time"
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

// Measured: SHOW ALL REPLICAS STATUS on mariadb:11.4, 2026-12-09, for a
// connection set with MASTER_SSL_CA, MASTER_SSL_CAPATH, MASTER_SSL_CRL and
// MASTER_SSL_CRLPATH. MariaDB has no TLS version or TLSv1.3 suite setting per
// connection, so both stay null.
func TestMariadbChannelCRL(t *testing.T) {
	ch := mariadbChannelFromStatus(map[string]string{
		"Connection_name":               "east",
		"Master_Host":                   "src.example.internal",
		"Master_SSL_Allowed":            "Yes",
		"Master_SSL_CA_File":            "/etc/mysql/ca.pem",
		"Master_SSL_CA_Path":            "/etc/mysql/ca.d",
		"Master_SSL_Cert":               "",
		"Master_SSL_Cipher":             "",
		"Master_SSL_Key":                "",
		"Master_SSL_Verify_Server_Cert": "Yes",
		"Master_SSL_Crl":                "/etc/mysql/crl.pem",
		"Master_SSL_Crlpath":            "/etc/mysql/crl.d",
	})
	if ch.sslCaPath != "/etc/mysql/ca.d" || ch.sslCrlFile != "/etc/mysql/crl.pem" || ch.sslCrlPath != "/etc/mysql/crl.d" {
		t.Errorf("CA path and CRL = %+v", ch)
	}
	if ch.tlsVersion.Valid || ch.hasTLSCiphersuites {
		t.Errorf("MariaDB channel reports a TLS version or suite setting: %+v", ch)
	}
}

func ns(s string) sql.NullString { return sql.NullString{String: s, Valid: true} }

func TestMysqlChannelFromConfiguration(t *testing.T) {
	tests := []struct {
		name string
		row  map[string]sql.NullString
		want replicationChannelRow
	}{
		{
			// Measured: mysql:8.4.13, 2026-12-09, CHANGE REPLICATION SOURCE TO
			// SOURCE_SSL=1, SOURCE_SSL_CA, SOURCE_SSL_CAPATH, SOURCE_SSL_CRL,
			// SOURCE_SSL_CRLPATH, SOURCE_TLS_VERSION='TLSv1.3',
			// SOURCE_TLS_CIPHERSUITES='TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256'.
			"TLSv1.3 only with suites",
			map[string]sql.NullString{
				"CHANNEL_NAME": ns("east"), "HOST": ns("src.example.internal"),
				"SSL_ALLOWED": ns("YES"), "SSL_VERIFY_SERVER_CERTIFICATE": ns("NO"),
				"SSL_CA_FILE": ns("/etc/mysql/ca.pem"), "SSL_CA_PATH": ns("/etc/mysql/ca.d"),
				"SSL_CERTIFICATE": ns(""), "SSL_CIPHER": ns(""), "SSL_KEY": ns(""),
				"SSL_CRL_FILE": ns("/etc/mysql/crl.pem"), "SSL_CRL_PATH": ns("/etc/mysql/crl.d"),
				"TLS_VERSION":      ns("TLSv1.3"),
				"TLS_CIPHERSUITES": ns("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"),
			},
			replicationChannelRow{
				channel: "east", host: "src.example.internal", sslAllowed: true,
				sslCaFile: "/etc/mysql/ca.pem", sslCaPath: "/etc/mysql/ca.d",
				sslCrlFile: "/etc/mysql/crl.pem", sslCrlPath: "/etc/mysql/crl.d",
				tlsVersion:         ns("TLSv1.3"),
				tlsCiphersuites:    ns("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"),
				hasTLSCiphersuites: true,
			},
		},
		{
			// Measured: mysql:8.4.13, 2026-12-09, SOURCE_TLS_CIPHERSUITES='',
			// which disables TLSv1.3 for the channel.
			"TLSv1.3 disabled",
			map[string]sql.NullString{
				"CHANNEL_NAME": ns("legacy"), "HOST": ns("old.example.internal"),
				"SSL_ALLOWED": ns("NO"), "SSL_VERIFY_SERVER_CERTIFICATE": ns("NO"),
				"TLS_VERSION": ns(""), "TLS_CIPHERSUITES": ns(""),
			},
			replicationChannelRow{
				channel: "legacy", host: "old.example.internal",
				tlsVersion: ns(""), tlsCiphersuites: ns(""), hasTLSCiphersuites: true,
			},
		},
		{
			// Measured: mysql:8.4.13, 2026-12-09, no TLS options: TLS_CIPHERSUITES
			// is NULL, the default suites.
			"defaults",
			map[string]sql.NullString{
				"CHANNEL_NAME": ns("dflt"), "HOST": ns("dflt.example.internal"),
				"SSL_ALLOWED": ns("NO"), "SSL_VERIFY_SERVER_CERTIFICATE": ns("NO"),
				"TLS_VERSION": ns(""), "TLS_CIPHERSUITES": {},
			},
			replicationChannelRow{
				channel: "dflt", host: "dflt.example.internal",
				tlsVersion: ns(""), hasTLSCiphersuites: true,
			},
		},
		{
			// Synthetic: MySQL before 8.0.19 has no TLS_CIPHERSUITES column; no
			// target showed this.
			"no TLS_CIPHERSUITES column",
			map[string]sql.NullString{
				"CHANNEL_NAME": ns(""), "HOST": ns("src"), "SSL_ALLOWED": ns("IGNORED"),
				"SSL_VERIFY_SERVER_CERTIFICATE": ns("NO"), "TLS_VERSION": ns("TLSv1.2"),
			},
			replicationChannelRow{host: "src", tlsVersion: ns("TLSv1.2")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mysqlChannelFromConfiguration(tt.row); got != tt.want {
				t.Errorf("got %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

// Measured: performance_schema.tls_channel_status on mysql:8.4.13,
// 2026-12-09, started with --tls-version=TLSv1.2,TLSv1.3,
// --admin-tls-version=TLSv1.3 and
// --admin-tls-ciphersuites=TLS_AES_256_GCM_SHA384, then ssl_cipher set and
// the admin certificate configured. Ssl_* counters omitted.
func TestTlsChannelArgs(t *testing.T) {
	main := tlsChannelArgs("mysql_main", map[string]string{
		"Current_tls_ca":           "ca.pem",
		"Current_tls_capath":       "",
		"Current_tls_cert":         "server-cert.pem",
		"Current_tls_cipher":       "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256",
		"Current_tls_ciphersuites": "",
		"Current_tls_crl":          "",
		"Current_tls_crlpath":      "",
		"Current_tls_key":          "server-key.pem",
		"Current_tls_version":      "TLSv1.2,TLSv1.3",
		"Enabled":                  "Yes",
		"Ssl_server_not_after":     "Dec  6 20:20:31 2036 GMT",
		"Ssl_server_not_before":    "Dec  9 20:20:31 2026 GMT",
		"Ssl_session_cache_mode":   "SERVER",
	})
	if main["name"].Value != "mysql_main" || main["enabled"].Value != true {
		t.Errorf("name/enabled = %v/%v", main["name"].Value, main["enabled"].Value)
	}
	if v := main["tlsVersions"].Value; !reflect.DeepEqual(v, []any{"TLSv1.2", "TLSv1.3"}) {
		t.Errorf("tlsVersions = %#v", v)
	}
	if v := main["sslCiphers"].Value; !reflect.DeepEqual(v, []any{"ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-AES128-GCM-SHA256"}) {
		t.Errorf("sslCiphers = %#v", v)
	}
	if v := main["tlsCiphersuites"].Value; !reflect.DeepEqual(v, []any{}) {
		t.Errorf("tlsCiphersuites = %#v", v)
	}
	if main["caFile"].Value != "ca.pem" || main["certFile"].Value != "server-cert.pem" || main["keyFile"].Value != "server-key.pem" || main["crlFile"].Value != "" {
		t.Errorf("files = %v %v %v %v", main["caFile"].Value, main["certFile"].Value, main["keyFile"].Value, main["crlFile"].Value)
	}
	if v := main["certificateNotAfter"].Value; !reflect.DeepEqual(v, ptrTime(time.Date(2036, 12, 6, 20, 20, 31, 0, time.UTC))) {
		t.Errorf("certificateNotAfter = %v", v)
	}
	if v := main["properties"].Value.(map[string]any)["Ssl_session_cache_mode"]; v != "SERVER" {
		t.Errorf("properties[Ssl_session_cache_mode] = %v", v)
	}

	// Measured on the same server before the admin certificate was set: the
	// admin channel had no certificate and TLS was off.
	admin := tlsChannelArgs("mysql_admin", map[string]string{
		"Current_tls_cert":         "",
		"Current_tls_cipher":       "",
		"Current_tls_ciphersuites": "TLS_AES_256_GCM_SHA384",
		"Current_tls_version":      "TLSv1.3",
		"Enabled":                  "No",
		"Ssl_server_not_after":     "",
		"Ssl_server_not_before":    "",
	})
	if admin["enabled"].Value != false {
		t.Error("Enabled No read as true")
	}
	if v := admin["tlsCiphersuites"].Value; !reflect.DeepEqual(v, []any{"TLS_AES_256_GCM_SHA384"}) {
		t.Errorf("tlsCiphersuites = %#v", v)
	}
	if v := admin["tlsVersions"].Value; !reflect.DeepEqual(v, []any{"TLSv1.3"}) {
		t.Errorf("tlsVersions = %#v", v)
	}
	if v := admin["certificateNotBefore"].Value; v != nil {
		t.Errorf("certificateNotBefore without a certificate = %v, want null", v)
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestParseCertificateTime(t *testing.T) {
	// Measured: mysql:8.4.13 Ssl_server_not_after, 2026-12-09.
	if got := parseCertificateTime("Dec  6 20:20:31 2036 GMT"); got == nil || !got.Equal(time.Date(2036, 12, 6, 20, 20, 31, 0, time.UTC)) {
		t.Errorf("single-digit day = %v", got)
	}
	// Synthetic: a two-digit day; no target showed this.
	if got := parseCertificateTime("Jan 16 08:00:00 2027 GMT"); got == nil || !got.Equal(time.Date(2027, 1, 16, 8, 0, 0, 0, time.UTC)) {
		t.Errorf("two-digit day = %v", got)
	}
	// Measured: empty on a channel without a certificate.
	if got := parseCertificateTime(""); got != nil {
		t.Errorf("empty = %v, want nil", got)
	}
	// Synthetic: another format reads as null, not a zero time; no target showed this.
	if got := parseCertificateTime("2036-12-06T20:20:31Z"); got != nil {
		t.Errorf("RFC 3339 = %v, want nil", got)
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
