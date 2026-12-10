// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strings"
	"testing"
	"time"

	"go.mondoo.com/mql/llx"
)

func strp(s string) *string { return &s }

var certificateColumns = []string{
	"version", "serial_number", "signature_algo", "issuer", "not_before", "not_after",
	"subject", "pkey_algo", "path", "default", "protocol",
}

func eqStrPtr(t *testing.T, field string, got *string, want string) {
	t.Helper()
	if got == nil {
		t.Errorf("%s = nil, want %q", field, want)
		return
	}
	if *got != want {
		t.Errorf("%s = %q, want %q", field, *got, want)
	}
}

func eqTimePtr(t *testing.T, field string, got *time.Time, want time.Time) {
	t.Helper()
	if got == nil {
		t.Errorf("%s = nil, want %v", field, want)
		return
	}
	if !got.Equal(want) {
		t.Errorf("%s = %v, want %v", field, *got, want)
	}
}

func TestCertificateFromRow(t *testing.T) {
	// Measured: clickhouse/clickhouse-server 26.11.16.15, 2026-12-10, a CA
	// configured with openSSL.server.caConfig. Nullable columns arrive as
	// *string, version as int32 and default as uint8.
	c, err := certificateFromRow(certificateColumns, []any{
		int32(3),
		strp("3741BC30E8211FBCF9F5C349D63C16FF393BEB21"),
		strp("ecdsa-with-SHA256"),
		strp("/CN=pqc10 Test CA/O=Example"),
		strp("261210221531Z"),
		strp("361207221531Z"),
		strp("/CN=pqc10 Test CA/O=Example"),
		strp("id-ecPublicKey"),
		"/etc/clickhouse-server/certs/ca.crt",
		uint8(0),
		"",
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.version != 3 {
		t.Errorf("version = %d, want 3", c.version)
	}
	eqStrPtr(t, "serialNumber", c.serialNumber, "3741BC30E8211FBCF9F5C349D63C16FF393BEB21")
	eqStrPtr(t, "signatureAlgorithm", c.signatureAlgorithm, "ecdsa-with-SHA256")
	eqStrPtr(t, "publicKeyAlgorithm", c.publicKeyAlgorithm, "id-ecPublicKey")
	eqStrPtr(t, "issuer", c.issuer, "/CN=pqc10 Test CA/O=Example")
	eqStrPtr(t, "subject", c.subject, "/CN=pqc10 Test CA/O=Example")
	eqTimePtr(t, "notBefore", c.notBefore, time.Date(2026, 12, 10, 22, 15, 31, 0, time.UTC))
	eqTimePtr(t, "notAfter", c.notAfter, time.Date(2036, 12, 7, 22, 15, 31, 0, time.UTC))
	if c.path != "/etc/clickhouse-server/certs/ca.crt" {
		t.Errorf("path = %q", c.path)
	}
	if c.defaultLocation {
		t.Error("defaultLocation = true for a caConfig certificate")
	}
	if c.protocol != "" {
		t.Errorf("protocol = %q, want empty", c.protocol)
	}

	// Measured: same server, a row from the operating system trust store.
	c, err = certificateFromRow(certificateColumns, []any{
		int32(3), strp("8210CFB0D240E3594463E0BB63828B00"), strp("sha256WithRSAEncryption"),
		strp("/C=US/O=Internet Security Research Group/CN=ISRG Root X1"),
		strp("150604110438Z"), strp("350604110438Z"),
		strp("/C=US/O=Internet Security Research Group/CN=ISRG Root X1"),
		strp("rsaEncryption"), "/etc/ssl/certs/4042bcee.0", uint8(1), "",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !c.defaultLocation {
		t.Error("defaultLocation = false for a trust store certificate")
	}
	eqStrPtr(t, "publicKeyAlgorithm", c.publicKeyAlgorithm, "rsaEncryption")
	eqTimePtr(t, "notAfter", c.notAfter, time.Date(2035, 6, 4, 11, 4, 38, 0, time.UTC))
}

func TestCertificateFromRowNullsAndOldSchema(t *testing.T) {
	// Synthetic: NULL in every nullable column, and the column set of a server
	// predating the protocol column; no target showed this.
	cols := certificateColumns[:10]
	c, err := certificateFromRow(cols, []any{
		int32(1), (*string)(nil), nil, nil, nil, (*string)(nil), nil, nil, "(embedded)", uint8(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.serialNumber != nil || c.signatureAlgorithm != nil || c.issuer != nil {
		t.Error("NULL string columns decoded as non-nil")
	}
	if c.notBefore != nil || c.notAfter != nil {
		t.Error("NULL time columns decoded as non-nil")
	}
	if c.path != "(embedded)" || !c.defaultLocation || c.protocol != "" {
		t.Errorf("got path=%q defaultLocation=%v protocol=%q", c.path, c.defaultLocation, c.protocol)
	}
}

func TestCertificateFromRowErrors(t *testing.T) {
	// Synthetic: shapes the decoder must refuse rather than read as empty.
	if _, err := certificateFromRow([]string{"issuer"}, []any{42}); err == nil {
		t.Error("int in a string column: no error")
	}
	if _, err := certificateFromRow([]string{"version", "issuer"}, []any{int32(3)}); err == nil {
		t.Error("column/value count mismatch: no error")
	}
	_, err := certificateFromRow([]string{"not_after"}, []any{strp("Dec 10 2036")})
	if !errors.Is(err, llx.ErrMalformedData) {
		t.Errorf("unparseable not_after: got %v, want a MalformedData error", err)
	}
}

func TestCertificateID(t *testing.T) {
	// Measured: a row of the 26.11.16.15 trust store; the id is a hash of its
	// columns under the server id.
	nb := time.Date(2015, 6, 4, 11, 4, 38, 0, time.UTC)
	na := time.Date(2035, 6, 4, 11, 4, 38, 0, time.UTC)
	isrg := certificateRow{
		version:      3,
		issuer:       strp("/C=US/O=Internet Security Research Group/CN=ISRG Root X1"),
		subject:      strp("/C=US/O=Internet Security Research Group/CN=ISRG Root X1"),
		serialNumber: strp("8210CFB0D240E3594463E0BB63828B00"), path: "/etc/ssl/certs/4042bcee.0",
		notBefore: &nb, notAfter: &na, defaultLocation: true,
	}
	// listIDs assigns ids the way trustedCertificates does for a result set.
	listIDs := func(rows ...certificateRow) []string {
		seen := map[string]int{}
		out := make([]string, len(rows))
		for i, r := range rows {
			out[i] = dedupeID(seen, certificateID("s", r))
		}
		return out
	}

	id := certificateID("s", isrg)
	if !strings.HasPrefix(id, "s/certificate/") || len(id) != len("s/certificate/")+64 {
		t.Errorf("certificateID = %q, want s/certificate/<sha256 hex>", id)
	}

	// Synthetic: a second certificate in the same file with the same issuer and
	// serial but another subject and notAfter; issuer+serial alone collided.
	other := isrg
	other.subject = strp("/CN=Impostor")
	na2 := na.AddDate(1, 0, 0)
	other.notAfter = &na2
	if certificateID("s", other) == id {
		t.Error("same issuer and serial with different subject and notAfter share an id")
	}

	// Synthetic: the same row first in one result set and second in another,
	// after a certificate was added in front of it; its id must not move.
	if got := listIDs(other, isrg)[1]; got != listIDs(isrg)[0] {
		t.Errorf("id moved with the row position: %q, then %q", listIDs(isrg)[0], got)
	}

	// Synthetic: three exact duplicate rows get distinct ids, the first one
	// keeping the plain hash.
	dups := listIDs(isrg, isrg, isrg)
	if dups[0] != id || dups[1] != id+"#2" || dups[2] != id+"#3" {
		t.Errorf("duplicate rows got ids %q", dups)
	}

	// Synthetic: a "/" moved from the end of path to the start of issuer. Joined
	// with "/" both read ".../a//b".
	p1 := certificateRow{path: "/etc/a/", issuer: strp("b"), serialNumber: strp("01")}
	p2 := certificateRow{path: "/etc/a", issuer: strp("/b"), serialNumber: strp("01")}
	if certificateID("s", p1) == certificateID("s", p2) {
		t.Error("moving a / between path and issuer gives the same id")
	}

	// Synthetic: NULL against an empty string in the same column.
	n1 := certificateRow{path: "/etc/a", issuer: nil}
	n2 := certificateRow{path: "/etc/a", issuer: strp("")}
	if certificateID("s", n1) == certificateID("s", n2) {
		t.Error("NULL and empty issuer give the same id")
	}

	// Synthetic: two certificates in one bundle file with NULL issuer and
	// serial, which shared an id when it was protocol/path/issuer/serial only.
	nb1 := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	a := certificateRow{path: "/etc/ca-bundle.pem", subject: strp("/CN=A"), notBefore: &nb1}
	b := certificateRow{path: "/etc/ca-bundle.pem", subject: strp("/CN=B"), notBefore: &nb1}
	if certificateID("s", a) == certificateID("s", b) {
		t.Errorf("rows with NULL issuer and serial share id %q", certificateID("s", a))
	}
}

func TestParseASN1Time(t *testing.T) {
	cases := []struct {
		in   string
		want time.Time
	}{
		// Measured: ISRG Root X1 notAfter in system.certificates, 26.11.16.15.
		{"350604110438Z", time.Date(2035, 6, 4, 11, 4, 38, 0, time.UTC)},
		// Synthetic: RFC 5280 two-digit year pivot; a year of 50 or above is 19YY,
		// where Go's "06" layout would read 2050..2068 for 50..68.
		{"500101000000Z", time.Date(1950, 1, 1, 0, 0, 0, 0, time.UTC)},
		{"681231235959Z", time.Date(1968, 12, 31, 23, 59, 59, 0, time.UTC)},
		{"491231235959Z", time.Date(2049, 12, 31, 23, 59, 59, 0, time.UTC)},
		// Synthetic: GeneralizedTime, used for dates from 2050 on.
		{"20510101000000Z", time.Date(2051, 1, 1, 0, 0, 0, 0, time.UTC)},
	}
	for _, c := range cases {
		got, err := parseASN1Time(c.in)
		if err != nil {
			t.Errorf("parseASN1Time(%q): %v", c.in, err)
			continue
		}
		if !got.Equal(c.want) {
			t.Errorf("parseASN1Time(%q) = %v, want %v", c.in, got, c.want)
		}
	}

	for _, bad := range []string{"", "2601", "26121022153Z1", "261310221531Z", "Dec 10 22:15:31 2036 GMT"} {
		if _, err := parseASN1Time(bad); err == nil {
			t.Errorf("parseASN1Time(%q): no error", bad)
		}
	}
}
