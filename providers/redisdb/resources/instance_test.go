// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strings"
	"testing"
)

func TestConfigUnavailableFailsOnlyConfigFields(t *testing.T) {
	r := &mqlRedisdbInstance{}
	r.configErr = configUnavailable("standalone", errConfigRenamed)
	r.setConfigFields(map[string]string{}, false)

	if r.ProtectedMode.Error == nil || r.RequirepassSet.Error == nil || r.BindsAllInterfaces.Error == nil || r.Port.Error == nil {
		t.Fatal("a CONFIG-derived field reads null without saying CONFIG is unavailable")
	}
	if !strings.Contains(r.ProtectedMode.Error.Error(), "rename-command") {
		t.Errorf("error = %q, want it to name rename-command", r.ProtectedMode.Error)
	}
	if !errors.Is(r.ProtectedMode.Error, errConfigRenamed) {
		t.Error("the server's reply was not kept")
	}
	if _, err := r.config(); err == nil {
		t.Error("config() = nil error on a server without CONFIG")
	}

	s := configUnavailable("sentinel", errConfigRenamed)
	if !strings.Contains(s.Error(), "Sentinel") {
		t.Errorf("sentinel error = %q, want it to name Sentinel", s)
	}
}

func strList(v []any) []string {
	res := make([]string, 0, len(v))
	for _, x := range v {
		res = append(res, x.(string))
	}
	return res
}

func TestSetTLSPolicyFields(t *testing.T) {
	t.Run("stock defaults", func(t *testing.T) {
		// Measured: redis:7.4, valkey/valkey:8 and redis:6.0 images, 2026-12-09,
		// CONFIG GET tls-* on a server started with no TLS configuration.
		r := &mqlRedisdbInstance{}
		r.setConfigFields(map[string]string{
			"tls-port":                  "0",
			"tls-protocols":             "",
			"tls-ciphers":               "",
			"tls-ciphersuites":          "",
			"tls-prefer-server-ciphers": "no",
			"tls-replication":           "no",
			"tls-cluster":               "no",
			"tls-dh-params-file":        "",
		}, true)
		if r.TlsProtocols.IsNull() || len(r.TlsProtocols.Data) != 0 {
			t.Errorf("tlsProtocols = %+v, want an empty list", r.TlsProtocols)
		}
		if r.TlsCiphers.IsNull() || len(r.TlsCiphers.Data) != 0 || r.TlsCiphersuites.IsNull() || len(r.TlsCiphersuites.Data) != 0 {
			t.Errorf("ciphers = %+v / %+v, want empty lists", r.TlsCiphers, r.TlsCiphersuites)
		}
		if r.TlsPreferServerCiphers.IsNull() || r.TlsPreferServerCiphers.Data ||
			r.TlsReplication.IsNull() || r.TlsReplication.Data || r.TlsCluster.IsNull() || r.TlsCluster.Data {
			t.Error("a yes/no TLS setting reads true or null on a stock server")
		}
		if r.TlsDhParamsFile.IsNull() || r.TlsDhParamsFile.Data != "" {
			t.Errorf("tlsDhParamsFile = %+v, want empty", r.TlsDhParamsFile)
		}
	})

	t.Run("configured policy", func(t *testing.T) {
		// Measured: redis:7.4 with TLS enabled and the settings below in
		// redis.conf, 2026-12-09; values as CONFIG GET returned them.
		r := &mqlRedisdbInstance{}
		r.setConfigFields(map[string]string{
			"tls-protocols":             "TLSv1.2 TLSv1.3",
			"tls-ciphers":               "ECDHE-RSA-AES256-GCM-SHA384:!aNULL",
			"tls-ciphersuites":          "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
			"tls-prefer-server-ciphers": "yes",
			"tls-replication":           "yes",
			"tls-cluster":               "yes",
			"tls-dh-params-file":        "/tls/dh.pem",
		}, true)
		assertList(t, "tlsProtocols", strList(r.TlsProtocols.Data), []string{"TLSv1.2", "TLSv1.3"})
		assertList(t, "tlsCiphers", strList(r.TlsCiphers.Data), []string{"ECDHE-RSA-AES256-GCM-SHA384", "!aNULL"})
		assertList(t, "tlsCiphersuites", strList(r.TlsCiphersuites.Data), []string{"TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"})
		if !r.TlsPreferServerCiphers.Data || !r.TlsReplication.Data || !r.TlsCluster.Data {
			t.Error("a yes TLS setting reads false")
		}
		if r.TlsDhParamsFile.Data != "/tls/dh.pem" {
			t.Errorf("tlsDhParamsFile = %q", r.TlsDhParamsFile.Data)
		}
	})

	t.Run("server without TLS settings", func(t *testing.T) {
		// Measured: redis:5 image, 2026-12-09: CONFIG GET tls-* returns nothing.
		r := &mqlRedisdbInstance{}
		r.setConfigFields(map[string]string{"port": "6379"}, true)
		if !r.TlsProtocols.IsNull() || !r.TlsCiphers.IsNull() || !r.TlsCiphersuites.IsNull() ||
			!r.TlsPreferServerCiphers.IsNull() || !r.TlsReplication.IsNull() || !r.TlsCluster.IsNull() ||
			!r.TlsDhParamsFile.IsNull() {
			t.Error("a TLS policy field reads a value on a server that reported none")
		}
	})
}

func TestSplitCipherList(t *testing.T) {
	// Synthetic: OpenSSL accepts colons, commas and spaces as cipher list
	// separators; no target showed the mixed form.
	assertList(t, "mixed", splitCipherList("HIGH:!aNULL, !MD5  @STRENGTH"), []string{"HIGH", "!aNULL", "!MD5", "@STRENGTH"})
	if got := splitCipherList(""); len(got) != 0 {
		t.Errorf("empty = %v", got)
	}
}

func TestSplitCiphersuites(t *testing.T) {
	// Synthetic: stray and trailing colons; no target showed this.
	assertList(t, "ciphersuites", splitCiphersuites(":TLS_AES_128_GCM_SHA256: :TLS_AES_256_GCM_SHA384:"), []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"})
	if got := splitCiphersuites(""); len(got) != 0 {
		t.Errorf("empty = %v", got)
	}
}

func assertList(t *testing.T, name string, got, want []string) {
	t.Helper()
	if strings.Join(got, "|") != strings.Join(want, "|") || len(got) != len(want) {
		t.Errorf("%s = %q, want %q", name, got, want)
	}
}
