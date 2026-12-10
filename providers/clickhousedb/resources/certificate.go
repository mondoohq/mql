// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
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

func strOrEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func timeOrEmpty(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// certificateID builds the cache id of a system.certificates row. Issuer and
// serial number identify a certificate within a file, so they key the id when
// both are present; a second copy of the same certificate in one file is the
// same certificate. When either is NULL the remaining columns are added, and
// the row's position as a last resort, so two such rows never share an id and
// the second never reads the first one's values from the cache.
func certificateID(serverID string, c certificateRow, row int) string {
	id := serverID + "/certificate/" + c.protocol + "/" + c.path + "/" +
		strOrEmpty(c.issuer) + "/" + strOrEmpty(c.serialNumber)
	if c.issuer != nil && c.serialNumber != nil {
		return id
	}
	return id + "/" + strOrEmpty(c.subject) + "/" + timeOrEmpty(c.notBefore) + "/" +
		timeOrEmpty(c.notAfter) + "/row" + strconv.Itoa(row)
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
			"__id":               llx.StringData(certificateID(serverID, c, len(list))),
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
