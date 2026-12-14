// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// errInvalidColumnName is SQL Server error 207, Invalid column name '%.*ls',
// which a column a release predates (sys.certificates.key_length before SQL
// Server 2016) returns.
const errInvalidColumnName = 207

type mqlMssqlCertificateInternal struct {
	cacheDER []byte
}

// certificatesQuery lists a database's certificates. CERTENCODED resolves a
// certificate id in the current database, so the query runs through the
// database's own sp_executesql rather than as a three-part name.
func certificatesQuery(database string, withKeyLength bool) string {
	keyLength := "key_length"
	if !withKeyLength {
		keyLength = "CAST(NULL AS int)"
	}
	return `EXEC ` + quoteName(database) + `.sys.sp_executesql N'SELECT certificate_id, name,
		ISNULL(subject, ''''), ISNULL(issuer_name, ''''), ISNULL(cert_serial_number, ''''),
		thumbprint, start_date, expiry_date, ` + keyLength + `,
		ISNULL(pvt_key_encryption_type_desc, ''''), pvt_key_last_backup_date,
		is_active_for_begin_dialog, CERTENCODED(certificate_id)
		FROM sys.certificates ORDER BY certificate_id'`
}

func (c *mqlMssqlDatabase) certificates() ([]any, error) {
	if err := requireDatabaseCatalog(c.MqlRuntime, c.Name.Data, "certificate"); err != nil {
		return nil, err
	}
	client, err := mssqlClient(c.MqlRuntime)
	if err != nil {
		return nil, err
	}
	rows, err := client.QueryContext(mssqlContext(), certificatesQuery(c.Name.Data, true))
	if err != nil && sqlErrorNumber(err) == errInvalidColumnName {
		rows, err = client.QueryContext(mssqlContext(), certificatesQuery(c.Name.Data, false))
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := []any{}
	for rows.Next() {
		var id int64
		var name, subject, issuer, serial, pvtKeyEncryption string
		var thumbprint, der []byte
		var startDate, expiryDate, lastBackup sql.NullTime
		var keyLength sql.NullInt64
		var activeForDialog bool
		if err := rows.Scan(&id, &name, &subject, &issuer, &serial, &thumbprint, &startDate, &expiryDate,
			&keyLength, &pvtKeyEncryption, &lastBackup, &activeForDialog, &der); err != nil {
			return nil, err
		}
		res, err := CreateResource(c.MqlRuntime, "mssql.certificate", map[string]*llx.RawData{
			"__id":                     llx.StringData(c.__id + "/certificate/" + name),
			"name":                     llx.StringData(name),
			"certificateId":            llx.IntData(id),
			"subject":                  llx.StringData(subject),
			"issuerName":               llx.StringData(issuer),
			"serialNumber":             llx.StringData(serial),
			"thumbprint":               llx.StringData(thumbprintHex(thumbprint)),
			"startDate":                llx.TimeDataPtr(nullTime(startDate)),
			"expiryDate":               llx.TimeDataPtr(nullTime(expiryDate)),
			"keyLength":                nullInt(keyLength),
			"privateKeyEncryptionType": llx.StringData(pvtKeyEncryption),
			"privateKeyLastBackupDate": llx.TimeDataPtr(nullTime(lastBackup)),
			"isActiveForBeginDialog":   llx.BoolData(activeForDialog),
		})
		if err != nil {
			return nil, err
		}
		cert := res.(*mqlMssqlCertificate)
		cert.cacheDER = der
		list = append(list, cert)
	}
	return list, rows.Err()
}

func (c *mqlMssqlCertificate) certificate() (plugin.Resource, error) {
	pemData, err := certificatePEMFromDER(c.cacheDER)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("mssql.certificate %q: %w", c.Name.Data, err))
	}
	if pemData == "" {
		c.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	certs, err := c.MqlRuntime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(pemData),
	})
	if err != nil {
		return nil, err
	}
	list, err := c.MqlRuntime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, _ := list.Value.([]any)
	if len(items) == 0 {
		c.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, ok := items[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return res, nil
}

// certificatePEMFromDER encodes the DER certificate CERTENCODED returns as a
// PEM block. No DER is no certificate; DER that does not parse is an error.
func certificatePEMFromDER(der []byte) (string, error) {
	if len(der) == 0 {
		return "", nil
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", err
	}
	return certificatesPEM([]*x509.Certificate{cert}), nil
}

// thumbprintHex renders a binary certificate thumbprint as upper-case hex, the
// form certificateThumbprint and Windows use.
func thumbprintHex(b []byte) string {
	return strings.ToUpper(hex.EncodeToString(b))
}
