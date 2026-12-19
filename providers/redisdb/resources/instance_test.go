// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"go.mondoo.com/mql/llx"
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

// Synthetic: replies shaped like the BACKUP STATUS documentation for Redis
// 8.10; no live 8.10 server was scanned.
func TestDecodeBackupStatus(t *testing.T) {
	started := time.Unix(1765000000, 0)
	ended := time.Unix(1765000300, 0)

	t.Run("sealed backup", func(t *testing.T) {
		b, err := decodeBackupStatus(&redis.BackupStatus{State: "sealed", StartTime: started, EndTime: ended}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !b.available || b.state != "sealed" || b.errMsg != "" {
			t.Errorf("got %+v", b)
		}
		if b.startedAt == nil || !b.startedAt.Equal(started) || b.endedAt == nil || !b.endedAt.Equal(ended) {
			t.Errorf("times = %v, %v", b.startedAt, b.endedAt)
		}
	})

	t.Run("failed backup keeps its reason", func(t *testing.T) {
		b, err := decodeBackupStatus(&redis.BackupStatus{State: "failed", Error: "aborted by user", StartTime: started}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if b.state != "failed" || b.errMsg != "aborted by user" {
			t.Errorf("got %+v", b)
		}
		if b.endedAt != nil {
			t.Errorf("endedAt = %v, want null for a backup never sealed", b.endedAt)
		}
	})

	t.Run("idle server has no times", func(t *testing.T) {
		b, err := decodeBackupStatus(&redis.BackupStatus{State: "idle"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !b.available || b.startedAt != nil || b.endedAt != nil {
			t.Errorf("got %+v, want available with null times", b)
		}
	})

	t.Run("server without BACKUP reads null", func(t *testing.T) {
		b, err := decodeBackupStatus(nil, errors.New("ERR unknown command 'backup', with args beginning with: 'status' "))
		if err != nil {
			t.Fatalf("err = %v, want nil on a server before 8.10", err)
		}
		if b.available {
			t.Error("available on a server without BACKUP")
		}
	})

	t.Run("refusal", func(t *testing.T) {
		denied := errors.New("NOPERM User nobackup has no permissions to run the 'backup|status' command")
		setStructuredErrors(t, true)
		_, err := decodeBackupStatus(nil, denied)
		if !errors.Is(err, llx.ErrForbidden) {
			t.Errorf("err kind = %v, want forbidden", llx.KindOf(err))
		}
		setStructuredErrors(t, false)
		b, err := decodeBackupStatus(nil, denied)
		if err != nil || b.available {
			t.Errorf("v13: got %+v, %v; want null fields and no error", b, err)
		}
	})

	t.Run("other errors propagate", func(t *testing.T) {
		if _, err := decodeBackupStatus(nil, errors.New("i/o timeout")); err == nil {
			t.Error("a transport error was swallowed")
		}
	})
}
