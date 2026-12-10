// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"go.mondoo.com/mql/llx"
)

// certificateRow is one row of system.certificates. The table has no PEM
// column, only the fields OpenSSL renders from the parsed certificate, so the
// resource carries those scalars rather than a parsed network.certificate.
type certificateRow struct {
	version            int64
	serialNumber       *string
	signatureAlgorithm *string
	issuer             *string
	subject            *string
	publicKeyAlgorithm *string
	notBefore          *time.Time
	notAfter           *time.Time
	path               string
	defaultLocation    bool
	protocol           string
}

// certificateFromRow decodes a system.certificates row read with SELECT *.
// The columns are matched by name because the table gained columns over time
// (protocol is absent on older servers), so a fixed column list would fail on
// one release line or another.
func certificateFromRow(columns []string, values []any) (certificateRow, error) {
	var c certificateRow
	if len(columns) != len(values) {
		return c, fmt.Errorf("system.certificates: %d columns but %d values", len(columns), len(values))
	}
	for i, name := range columns {
		v := values[i]
		var err error
		switch name {
		case "version":
			c.version, err = intValue(name, v)
		case "serial_number":
			c.serialNumber, err = nullableString(name, v)
		case "signature_algo":
			c.signatureAlgorithm, err = nullableString(name, v)
		case "issuer":
			c.issuer, err = nullableString(name, v)
		case "subject":
			c.subject, err = nullableString(name, v)
		case "pkey_algo":
			c.publicKeyAlgorithm, err = nullableString(name, v)
		case "not_before":
			c.notBefore, err = nullableASN1Time(name, v)
		case "not_after":
			c.notAfter, err = nullableASN1Time(name, v)
		case "path":
			var p *string
			p, err = nullableString(name, v)
			if p != nil {
				c.path = *p
			}
		case "protocol":
			var p *string
			p, err = nullableString(name, v)
			if p != nil {
				c.protocol = *p
			}
		case "default":
			var n int64
			n, err = intValue(name, v)
			c.defaultLocation = n != 0
		}
		if err != nil {
			return c, err
		}
	}
	return c, nil
}

func nullableString(column string, v any) (*string, error) {
	switch t := v.(type) {
	case nil:
		return nil, nil
	case string:
		return &t, nil
	case *string:
		return t, nil
	default:
		return nil, fmt.Errorf("system.certificates: unexpected type %T for column %s", v, column)
	}
}

func intValue(column string, v any) (int64, error) {
	switch t := v.(type) {
	case int32:
		return int64(t), nil
	case int64:
		return t, nil
	case uint8:
		return int64(t), nil
	case int:
		return int64(t), nil
	case bool:
		if t {
			return 1, nil
		}
		return 0, nil
	default:
		return 0, fmt.Errorf("system.certificates: unexpected type %T for column %s", v, column)
	}
}

func nullableASN1Time(column string, v any) (*time.Time, error) {
	s, err := nullableString(column, v)
	if err != nil || s == nil || *s == "" {
		return nil, err
	}
	t, err := parseASN1Time(*s)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("system.certificates: column %s: %w", column, err))
	}
	return &t, nil
}

// parseASN1Time parses the validity times as system.certificates prints them:
// the certificate's raw ASN.1 time string. RFC 5280 encodes dates through 2049
// as UTCTime (YYMMDDHHMMSSZ) and later ones as GeneralizedTime
// (YYYYMMDDHHMMSSZ). A two-digit year below 50 is 20YY, otherwise 19YY
// (RFC 5280 4.1.2.5.1), which differs from the 69 pivot of Go's "06" layout.
func parseASN1Time(s string) (time.Time, error) {
	switch len(s) {
	case 13: // UTCTime
		t, err := time.Parse("20060102150405Z", "20"+s)
		if err != nil {
			return time.Time{}, fmt.Errorf("cannot parse UTCTime %q", s)
		}
		yy, _ := strconv.Atoi(s[:2])
		if yy >= 50 {
			t = t.AddDate(-100, 0, 0)
		}
		return t, nil
	case 15: // GeneralizedTime
		t, err := time.Parse("20060102150405Z", s)
		if err != nil {
			return time.Time{}, fmt.Errorf("cannot parse GeneralizedTime %q", s)
		}
		return t, nil
	default:
		return time.Time{}, fmt.Errorf("cannot parse certificate time %q", s)
	}
}

func timeOrNil(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Format(time.RFC3339)
}

// certificateID builds the cache id of a system.certificates row from a
// SHA-256 over every column. Issuer and serial alone do not identify a row: a
// file can hold two different certificates with the same pair, and either can
// be NULL. The columns are JSON-encoded as a list, so a "/" moving from one
// column to the next, or a NULL against an empty string, changes the hash. The
// row's position is left out so the id stays the same when rows are added.
func certificateID(serverID string, c certificateRow) string {
	key, _ := json.Marshal([]any{
		c.version, c.serialNumber, c.signatureAlgorithm, c.issuer, c.subject,
		c.publicKeyAlgorithm, timeOrNil(c.notBefore), timeOrNil(c.notAfter),
		c.path, c.defaultLocation, c.protocol,
	})
	sum := sha256.Sum256(key)
	return serverID + "/certificate/" + hex.EncodeToString(sum[:])
}

// dedupeID returns id the first time it is seen and id#2, id#3, ... after
// that, so exact duplicate rows each get their own resource.
func dedupeID(seen map[string]int, id string) string {
	seen[id]++
	if n := seen[id]; n > 1 {
		return id + "#" + strconv.Itoa(n)
	}
	return id
}

func (r *mqlClickhousedbInstance) trustedCertificates() ([]any, error) {
	conn := clickhousedbConnection(r.MqlRuntime)
	db, err := conn.Client()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(conn.Context(), `SELECT * FROM system.certificates`)
	if err != nil {
		return refusedList(err, "SELECT ON system.certificates")
	}
	defer rows.Close()

	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}

	serverID := conn.ServerID()
	list := []any{}
	seen := map[string]int{}
	for rows.Next() {
		values := make([]any, len(columns))
		ptrs := make([]any, len(columns))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		c, err := certificateFromRow(columns, values)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "clickhousedb.certificate", map[string]*llx.RawData{
			"__id":               llx.StringData(dedupeID(seen, certificateID(serverID, c))),
			"version":            llx.IntData(c.version),
			"serialNumber":       llx.StringDataPtr(c.serialNumber),
			"signatureAlgorithm": llx.StringDataPtr(c.signatureAlgorithm),
			"publicKeyAlgorithm": llx.StringDataPtr(c.publicKeyAlgorithm),
			"issuer":             llx.StringDataPtr(c.issuer),
			"subject":            llx.StringDataPtr(c.subject),
			"notBefore":          llx.TimeDataPtr(c.notBefore),
			"notAfter":           llx.TimeDataPtr(c.notAfter),
			"path":               llx.StringData(c.path),
			"defaultLocation":    llx.BoolData(c.defaultLocation),
			"protocol":           llx.StringData(c.protocol),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, rows.Err()
}
