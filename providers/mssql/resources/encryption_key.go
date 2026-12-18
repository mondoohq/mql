// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"database/sql"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

type mqlMssqlDatabaseEncryptionKeyInternal struct {
	cacheEncryptorThumbprint []byte
}

// encryptionStateDesc maps sys.dm_database_encryption_keys.encryption_state
// to the name encryption_state_desc gives it on SQL Server 2019 and later.
// The number is read instead of the name so SQL Server 2017 and earlier,
// which lack the column, report the same values.
func encryptionStateDesc(state int64) string {
	switch state {
	case 0:
		return "NONE"
	case 1:
		return "UNENCRYPTED"
	case 2:
		return "ENCRYPTION_IN_PROGRESS"
	case 3:
		return "ENCRYPTED"
	case 4:
		return "KEY_CHANGE_IN_PROGRESS"
	case 5:
		return "DECRYPTION_IN_PROGRESS"
	case 6:
		return "PROTECTION_CHANGE_IN_PROGRESS"
	default:
		return ""
	}
}

// dmvTime reads a date of sys.dm_database_encryption_keys, which reports
// 1900-01-01 for a date that was never set (set_date of tempdb's key).
func dmvTime(t sql.NullTime) *time.Time {
	if !t.Valid || t.Time.Year() <= 1900 {
		return nil
	}
	return &t.Time
}

func (c *mqlMssqlDatabase) encryptionKey() (*mqlMssqlDatabaseEncryptionKey, error) {
	client, err := mssqlClient(c.MqlRuntime)
	if err != nil {
		return nil, err
	}
	const q = `SELECT encryption_state, ISNULL(key_algorithm, ''), ISNULL(key_length, 0),
		ISNULL(encryptor_type, ''), encryptor_thumbprint,
		create_date, regenerate_date, set_date, opened_date
		FROM sys.dm_database_encryption_keys WHERE database_id = @p1`
	var state, keyLength int64
	var algorithm, encryptorType string
	var thumbprint []byte
	var createDate, regenerateDate, setDate, openedDate sql.NullTime
	err = client.QueryRowContext(mssqlContext(), q, sql.Named("p1", c.DatabaseId.Data)).Scan(
		&state, &algorithm, &keyLength, &encryptorType, &thumbprint,
		&createDate, &regenerateDate, &setDate, &openedDate)
	if err == sql.ErrNoRows {
		c.EncryptionKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if err != nil {
		if isRefusal(err) {
			// The DMV needs VIEW SERVER SECURITY STATE from SQL Server 2022
			// and VIEW SERVER STATE before it.
			return nil, llx.Forbidden(err, llx.WithPermissions("VIEW SERVER SECURITY STATE", "VIEW SERVER STATE"))
		}
		return nil, err
	}

	res, err := CreateResource(c.MqlRuntime, "mssql.databaseEncryptionKey", map[string]*llx.RawData{
		"__id":            llx.StringData(c.__id + "/encryptionKey"),
		"encryptionState": llx.StringData(encryptionStateDesc(state)),
		"keyAlgorithm":    llx.StringData(algorithm),
		"keyLength":       llx.IntData(keyLength),
		"encryptorType":   llx.StringData(encryptorType),
		"createDate":      llx.TimeDataPtr(dmvTime(createDate)),
		"regenerateDate":  llx.TimeDataPtr(dmvTime(regenerateDate)),
		"setDate":         llx.TimeDataPtr(dmvTime(setDate)),
		"openedDate":      llx.TimeDataPtr(dmvTime(openedDate)),
	})
	if err != nil {
		return nil, err
	}
	key := res.(*mqlMssqlDatabaseEncryptionKey)
	key.cacheEncryptorThumbprint = thumbprint
	return key, nil
}

// masterDatabase returns the master database, where the certificates and
// asymmetric keys that protect database encryption keys live.
func masterDatabase(runtime *plugin.Runtime) (*mqlMssqlDatabase, error) {
	res, err := NewResource(runtime, "mssql.database", map[string]*llx.RawData{
		"name": llx.StringData("master"),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlMssqlDatabase), nil
}

func (c *mqlMssqlDatabaseEncryptionKey) encryptorCertificate() (*mqlMssqlCertificate, error) {
	if c.EncryptorType.Data != "CERTIFICATE" || len(c.cacheEncryptorThumbprint) == 0 {
		c.EncryptorCertificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	master, err := masterDatabase(c.MqlRuntime)
	if err != nil {
		return nil, err
	}
	certs := master.GetCertificates()
	if certs.Error != nil {
		return nil, certs.Error
	}
	want := thumbprintHex(c.cacheEncryptorThumbprint)
	for _, item := range certs.Data {
		cert, ok := item.(*mqlMssqlCertificate)
		if ok && cert.Thumbprint.Data == want {
			return cert, nil
		}
	}
	c.EncryptorCertificate.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (c *mqlMssqlDatabaseEncryptionKey) encryptorAsymmetricKey() (*mqlMssqlAsymmetricKey, error) {
	if c.EncryptorType.Data != "ASYMMETRIC KEY" || len(c.cacheEncryptorThumbprint) == 0 {
		c.EncryptorAsymmetricKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	client, err := mssqlClient(c.MqlRuntime)
	if err != nil {
		return nil, err
	}
	// mssql.asymmetricKey carries no thumbprint, so the name is looked up
	// here and matched against master's list.
	var name string
	err = client.QueryRowContext(mssqlContext(),
		`SELECT name FROM master.sys.asymmetric_keys WHERE thumbprint = @p1`,
		sql.Named("p1", c.cacheEncryptorThumbprint)).Scan(&name)
	if err == sql.ErrNoRows {
		c.EncryptorAsymmetricKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	master, err := masterDatabase(c.MqlRuntime)
	if err != nil {
		return nil, err
	}
	keys := master.GetAsymmetricKeys()
	if keys.Error != nil {
		return nil, keys.Error
	}
	for _, item := range keys.Data {
		key, ok := item.(*mqlMssqlAsymmetricKey)
		if ok && key.Name.Data == name {
			return key, nil
		}
	}
	c.EncryptorAsymmetricKey.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
