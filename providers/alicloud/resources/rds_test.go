// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	rdsclient "github.com/alibabacloud-go/rds-20140815/v17/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// TestRdsStatusEnabled covers the on/off classifier shared by the TDE and SQL
// Explorer readers. The two APIs spell the same state differently (Enabled vs
// Enable), and every unrecognised value has to read as off: a status that
// silently became true would report encryption or auditing on an instance that
// has neither.
func TestRdsStatusEnabled(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status *string
		want   bool
	}{
		{"nil is off", nil, false},
		{"empty is off", new(""), false},
		{"TDE spelling", new("Enabled"), true},
		{"SQL Explorer spelling", new("Enable"), true},
		{"lowercase", new("enabled"), true},
		{"surrounding space", new("  Enable  "), true},
		{"disabled", new("Disabled"), false},
		{"disable", new("Disable"), false},
		{"unrecognised value is off", new("Pending"), false},
		{"substring must not match", new("NotEnabled"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, rdsStatusEnabled(tc.status))
		})
	}
}

// TestRdsRetentionDays covers the string-to-days conversion for the SQL
// Explorer retention window. Anything unreadable must land on 0, which fails a
// minimum-retention assertion rather than satisfying it with a made-up number.
func TestRdsRetentionDays(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value *string
		want  int64
	}{
		{"nil is zero", nil, 0},
		{"empty is zero", new(""), 0},
		{"garbage is zero", new("forever"), 0},
		{"negative is zero", new("-1"), 0},
		{"thirty days", new("30"), 30},
		{"surrounding space", new(" 365 "), 365},
		{"six months", new("180"), 180},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, rdsRetentionDays(tc.value))
		})
	}
}

// TestRdsRunningParameters covers the parameter map build. It must read the
// running parameters and not the configured ones: a parameter changed but not
// yet applied is not in effect, and reporting it would say a PostgreSQL
// instance is logging connections before the restart that makes it true.
func TestRdsRunningParameters(t *testing.T) {
	param := func(name, value string) *rdsclient.DescribeParametersResponseBodyRunningParametersDBInstanceParameter {
		return &rdsclient.DescribeParametersResponseBodyRunningParametersDBInstanceParameter{
			ParameterName:  new(name),
			ParameterValue: new(value),
		}
	}

	t.Run("nil body is an empty map, not nil", func(t *testing.T) {
		assert.Equal(t, map[string]any{}, rdsRunningParameters(nil))
	})

	t.Run("no running parameters is an empty map", func(t *testing.T) {
		assert.Equal(t, map[string]any{}, rdsRunningParameters(&rdsclient.DescribeParametersResponseBody{}))
	})

	t.Run("running parameters are keyed by name", func(t *testing.T) {
		got := rdsRunningParameters(&rdsclient.DescribeParametersResponseBody{
			RunningParameters: &rdsclient.DescribeParametersResponseBodyRunningParameters{
				DBInstanceParameter: []*rdsclient.DescribeParametersResponseBodyRunningParametersDBInstanceParameter{
					param("log_connections", "on"),
					param("log_disconnections", "off"),
					param("log_duration", "on"),
				},
			},
		})
		assert.Equal(t, map[string]any{
			"log_connections":    "on",
			"log_disconnections": "off",
			"log_duration":       "on",
		}, got)
	})

	t.Run("nil and unnamed entries are dropped", func(t *testing.T) {
		got := rdsRunningParameters(&rdsclient.DescribeParametersResponseBody{
			RunningParameters: &rdsclient.DescribeParametersResponseBodyRunningParameters{
				DBInstanceParameter: []*rdsclient.DescribeParametersResponseBodyRunningParametersDBInstanceParameter{
					nil,
					{ParameterName: new("")},
					{ParameterName: nil, ParameterValue: new("on")},
					param("log_duration", "on"),
				},
			},
		})
		assert.Equal(t, map[string]any{"log_duration": "on"}, got)
	})

	t.Run("a parameter with no value reports empty, not missing", func(t *testing.T) {
		got := rdsRunningParameters(&rdsclient.DescribeParametersResponseBody{
			RunningParameters: &rdsclient.DescribeParametersResponseBodyRunningParameters{
				DBInstanceParameter: []*rdsclient.DescribeParametersResponseBodyRunningParametersDBInstanceParameter{
					{ParameterName: new("log_statement")},
				},
			},
		})
		assert.Equal(t, map[string]any{"log_statement": ""}, got)
	})

	t.Run("configured-but-unapplied parameters are not reported", func(t *testing.T) {
		got := rdsRunningParameters(&rdsclient.DescribeParametersResponseBody{
			ConfigParameters: &rdsclient.DescribeParametersResponseBodyConfigParameters{
				DBInstanceParameter: []*rdsclient.DescribeParametersResponseBodyConfigParametersDBInstanceParameter{
					{ParameterName: new("log_connections"), ParameterValue: new("on")},
				},
			},
		})
		assert.Equal(t, map[string]any{}, got)
	})
}

// TestRdsOperatorPermissionFrom covers the decode of the access granted to
// Alibaba Cloud technical support, from the JSON the API returns, so a
// mistyped struct tag or a split on the wrong separator cannot report "no
// grant" on an instance that has one.
func TestRdsOperatorPermissionFrom(t *testing.T) {
	decode := func(t *testing.T, body string) *rdsOperatorPermission {
		var resp rdsclient.DescribeOperatorPermissionResponseBody
		require.NoError(t, json.Unmarshal([]byte(body), &resp))
		return rdsOperatorPermissionFrom(&resp)
	}

	t.Run("grant with both privileges", func(t *testing.T) {
		// Synthetic: response shape and values from the SDK's documented
		// example; no live instance with a grant was available.
		got := decode(t, `{"CreatedTime":"2026-10-12T02:27:04Z","ExpiredTime":"2030-01-01T11:58:17Z","Privileges":"Control,Data","RequestId":"r1"}`)
		assert.Equal(t, []string{"Control", "Data"}, got.privileges)
		require.NotNil(t, got.created)
		require.NotNil(t, got.expires)
		assert.Equal(t, time.Date(2026, 10, 12, 2, 27, 4, 0, time.UTC), *got.created)
		assert.Equal(t, time.Date(2030, 1, 1, 11, 58, 17, 0, time.UTC), *got.expires)
	})

	t.Run("spaces and empty members are dropped", func(t *testing.T) {
		// Synthetic: separator variants no target showed.
		got := decode(t, `{"Privileges":" Control , ,Data,"}`)
		assert.Equal(t, []string{"Control", "Data"}, got.privileges)
	})

	t.Run("no grant is an empty list and null times", func(t *testing.T) {
		// Synthetic: an instance with no grant; no target showed this.
		for _, body := range []string{`{"RequestId":"r1"}`, `{"Privileges":"","CreatedTime":"","ExpiredTime":"","RequestId":"r1"}`} {
			got := decode(t, body)
			assert.Equal(t, []string{}, got.privileges)
			assert.Nil(t, got.created)
			assert.Nil(t, got.expires)
		}
	})

	t.Run("nil body is no grant", func(t *testing.T) {
		got := rdsOperatorPermissionFrom(nil)
		assert.Equal(t, []string{}, got.privileges)
		assert.Nil(t, got.expires)
	})
}

// TestRdsOperatorPermissionActive covers the derived "support currently holds
// access" predicate. A grant without an expiry has to count as active, so a
// check for no standing access fails on it.
func TestRdsOperatorPermissionActive(t *testing.T) {
	// Synthetic: grants built around a fixed instant; no target showed these.
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)
	for _, tc := range []struct {
		name string
		p    *rdsOperatorPermission
		want bool
	}{
		{"nil", nil, false},
		{"no privileges", &rdsOperatorPermission{privileges: []string{}, expires: &future}, false},
		{"unexpired grant", &rdsOperatorPermission{privileges: []string{"Control"}, expires: &future}, true},
		{"expired grant", &rdsOperatorPermission{privileges: []string{"Data"}, expires: &past}, false},
		{"expires exactly now", &rdsOperatorPermission{privileges: []string{"Data"}, expires: &now}, false},
		{"grant without expiry is standing", &rdsOperatorPermission{privileges: []string{"Control"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.p.active(now))
		})
	}
}

// TestRdsPeerInstance covers how a disaster recovery replica or warm standby is
// read from the instance detail. No id means no peer, so the accessor reports
// null; a peer that names no region is looked up in the instance's own region.
func TestRdsPeerInstance(t *testing.T) {
	// Synthetic: the API documents DrReplicaInfo and WarmStandbyInfo only by
	// field name; no instance with a replica was available to measure.
	for _, tc := range []struct {
		name       string
		insName    *string
		region     *string
		wantID     string
		wantRegion string
	}{
		{"absent", nil, nil, "", ""},
		{"empty id ignores region", new(""), new("cn-shanghai"), "", ""},
		{"blank id", new("  "), nil, "", ""},
		{"cross-region peer", new("rm-dr1"), new("cn-shanghai"), "rm-dr1", "cn-shanghai"},
		{"peer without region uses own region", new("rm-dr1"), new(""), "rm-dr1", "cn-hangzhou"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, region := rdsPeerInstance(tc.insName, tc.region, "cn-hangzhou")
			assert.Equal(t, tc.wantID, id)
			assert.Equal(t, tc.wantRegion, region)
		})
	}
}

// TestRdsInstanceAttributePeersDecode checks that the SDK struct tags for the
// disaster recovery replica and warm standby match the documented response
// field names, so a renamed tag cannot silently turn both accessors null.
func TestRdsInstanceAttributePeersDecode(t *testing.T) {
	// Synthetic: response shape from the DescribeDBInstanceAttribute API
	// reference, with invented ids.
	body := `{"Items":{"DBInstanceAttribute":[{"DBInstanceId":"rm-primary","DrReplicaInfo":{"InsName":"rm-dr1","Region":"cn-shanghai","UnitCode":"u1"},"WarmStandbyInfo":{"InsName":"rm-ws1","Region":"","UnitCode":""}}]}}`
	var resp rdsclient.DescribeDBInstanceAttributeResponseBody
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	require.Len(t, resp.Items.DBInstanceAttribute, 1)
	attr := resp.Items.DBInstanceAttribute[0]
	require.NotNil(t, attr.DrReplicaInfo)
	require.NotNil(t, attr.WarmStandbyInfo)

	id, region := rdsPeerInstance(attr.DrReplicaInfo.InsName, attr.DrReplicaInfo.Region, "cn-hangzhou")
	assert.Equal(t, "rm-dr1", id)
	assert.Equal(t, "cn-shanghai", region)

	id, region = rdsPeerInstance(attr.WarmStandbyInfo.InsName, attr.WarmStandbyInfo.Region, "cn-hangzhou")
	assert.Equal(t, "rm-ws1", id)
	assert.Equal(t, "cn-hangzhou", region)
}

// TestRdsTwoState covers the on/off decoder for the backup policy settings the
// API returns as strings. Every spelling the policy uses must decode, and an
// absent or unrecognised value must stay nil so the field reads null instead
// of claiming log backup is off (or on) for an instance that never said.
func TestRdsTwoState(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value *string
		want  *bool
	}{
		// Synthetic: spellings from the DescribeBackupPolicy API reference;
		// no live instance was available.
		{"EnableBackupLog on", new("1"), new(true)},
		{"EnableBackupLog off", new("0"), new(false)},
		{"BackupLog on", new("Enable"), new(true)},
		{"BackupLog off", new("Disabled"), new(false)},
		{"HighSpaceUsageProtection off", new("Disable"), new(false)},
		{"lowercase and space", new(" enable "), new(true)},
		{"True string", new("True"), new(true)},
		{"False string", new("False"), new(false)},
		// Synthetic: RequireUpdate spellings from the DescribeDBInstanceSSL
		// API reference (Yes/No on MySQL and SQL Server).
		{"RequireUpdate yes", new("Yes"), new(true)},
		{"RequireUpdate no", new("No"), new(false)},
		{"nil is unknown", nil, nil},
		{"empty is unknown", new(""), nil},
		{"unrecognised is unknown", new("Pending"), nil},
		{"substring must not match", new("NotEnabled"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, rdsTwoState(tc.value))
		})
	}
}

// TestRdsCompressed covers CompressType, where 0 is the only value that means
// uncompressed. Reading it as a plain on/off flag would call method codes 2, 4
// and 8 uncompressed.
func TestRdsCompressed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value *string
		want  *bool
	}{
		// Synthetic: codes from the DescribeBackupPolicy API reference.
		{"no compression", new("0"), new(false)},
		{"zlib", new("1"), new(true)},
		{"parallel zlib", new("2"), new(true)},
		{"QuickLZ with table restore", new("4"), new(true)},
		{"QuickLZ", new("8"), new(true)},
		{"nil is unknown", nil, nil},
		{"empty is unknown", new(""), nil},
		{"non-numeric is unknown", new("zlib"), nil},
		{"negative is unknown", new("-1"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, rdsCompressed(tc.value))
		})
	}
}

// TestRdsIntString covers the archive retention period, a day count the API
// returns as a string.
func TestRdsIntString(t *testing.T) {
	// Synthetic: no live instance was available.
	assert.Equal(t, new(int64(365)), rdsIntString(new("365")))
	assert.Equal(t, new(int64(0)), rdsIntString(new("0")))
	assert.Equal(t, new(int64(30)), rdsIntString(new(" 30 ")))
	assert.Nil(t, rdsIntString(nil))
	assert.Nil(t, rdsIntString(new("")))
	assert.Nil(t, rdsIntString(new("forever")))
	assert.Nil(t, rdsIntString(new("-1")))
}

// TestRdsBackupPolicyFromDecode decodes DescribeBackupPolicy responses through
// the SDK's JSON tags, so a renamed tag or a field wired to the wrong source
// shows up as a wrong value rather than a silent null.
func TestRdsBackupPolicyFromDecode(t *testing.T) {
	t.Run("MySQL", func(t *testing.T) {
		// Synthetic: field names and example values from the
		// DescribeBackupPolicy API reference; no live instance was available.
		body := `{"BackupRetentionPeriod":7,"PreferredBackupPeriod":"Monday,Wednesday,Friday,Sunday","PreferredBackupTime":"15:00Z-16:00Z","EnableBackupLog":"1","BackupLog":"Enable","LogBackupRetentionPeriod":14,"LocalLogRetentionHours":18,"HighSpaceUsageProtection":"Enable","EnablePitrProtection":true,"PitrRetentionPeriod":5,"CompressType":"4","ArchiveBackupRetentionPeriod":"365","ReleasedKeepPolicy":"Lastest","RequestId":"B87E2AB3-B7C9-4394-9160-7F639F732031"}`
		var resp rdsclient.DescribeBackupPolicyResponseBody
		require.NoError(t, json.Unmarshal([]byte(body), &resp))
		p := rdsBackupPolicyFrom(&resp)

		assert.Nil(t, p.immutableBackupEnabled, "MySQL does not report immutable backup")
		assert.Equal(t, new(int64(7)), p.backupRetentionDays)
		assert.Equal(t, []string{"Monday", "Wednesday", "Friday", "Sunday"}, p.preferredBackupPeriod)
		assert.Equal(t, "15:00Z-16:00Z", p.preferredBackupTime)
		assert.Equal(t, new(true), p.logBackupEnabled)
		assert.Equal(t, new(int64(14)), p.logBackupRetentionDays)
		assert.Equal(t, new(int64(18)), p.localLogRetentionHours)
		assert.Equal(t, new(true), p.highSpaceUsageProtection)
		assert.Equal(t, new(true), p.pitrEnabled)
		assert.Equal(t, new(int64(5)), p.pitrRetentionDays)
		assert.Equal(t, "", p.backupMethod)
		assert.Equal(t, new(true), p.backupCompressed)
		assert.Equal(t, new(int64(365)), p.archiveBackupRetentionDays)
		assert.Equal(t, "Lastest", p.releasedBackupKeepPolicy)
	})

	t.Run("PostgreSQL with immutable backup", func(t *testing.T) {
		// Synthetic: PostgreSQL is the only engine that reports
		// EnableImmutableBackup; log backup off in the 1/0 spelling.
		body := `{"BackupRetentionPeriod":30,"EnableImmutableBackup":true,"EnableBackupLog":"0","LogBackupRetentionPeriod":7,"CompressType":"0"}`
		var resp rdsclient.DescribeBackupPolicyResponseBody
		require.NoError(t, json.Unmarshal([]byte(body), &resp))
		p := rdsBackupPolicyFrom(&resp)

		assert.Equal(t, new(true), p.immutableBackupEnabled)
		assert.Equal(t, new(int64(30)), p.backupRetentionDays)
		assert.Equal(t, new(false), p.logBackupEnabled)
		assert.Equal(t, new(false), p.backupCompressed)
		assert.Nil(t, p.pitrEnabled)
		assert.Nil(t, p.highSpaceUsageProtection)
		assert.Nil(t, p.localLogRetentionHours)
		assert.Nil(t, p.archiveBackupRetentionDays)
	})

	t.Run("SQL Server reports only BackupLog", func(t *testing.T) {
		// Synthetic: EnableBackupLog absent, so log backup falls back to the
		// BackupLog spelling.
		body := `{"BackupLog":"Disabled","BackupMethod":"Snapshot"}`
		var resp rdsclient.DescribeBackupPolicyResponseBody
		require.NoError(t, json.Unmarshal([]byte(body), &resp))
		p := rdsBackupPolicyFrom(&resp)

		assert.Equal(t, new(false), p.logBackupEnabled)
		assert.Equal(t, "Snapshot", p.backupMethod)
	})

	t.Run("absent body", func(t *testing.T) {
		// Synthetic: nothing reported must read as null, not false or 0.
		p := rdsBackupPolicyFrom(nil)
		assert.Nil(t, p.immutableBackupEnabled)
		assert.Nil(t, p.backupRetentionDays)
		assert.Nil(t, p.logBackupEnabled)
		assert.Nil(t, p.backupCompressed)
		assert.NotNil(t, p.preferredBackupPeriod)
		assert.Empty(t, p.preferredBackupPeriod)
	})
}

// TestRdsHasPublicEndpoint covers the endpoint classifier behind
// publicNetworkAccess.
func TestRdsHasPublicEndpoint(t *testing.T) {
	info := func(ipType string) *rdsclient.DescribeDBInstanceNetInfoResponseBodyDBInstanceNetInfosDBInstanceNetInfo {
		return &rdsclient.DescribeDBInstanceNetInfoResponseBodyDBInstanceNetInfosDBInstanceNetInfo{IPType: new(ipType)}
	}
	// Synthetic: IP types as the DescribeDBInstanceNetInfo reference lists them.
	assert.True(t, rdsHasPublicEndpoint([]*rdsclient.DescribeDBInstanceNetInfoResponseBodyDBInstanceNetInfosDBInstanceNetInfo{info("Private"), info("Public")}))
	assert.True(t, rdsHasPublicEndpoint([]*rdsclient.DescribeDBInstanceNetInfoResponseBodyDBInstanceNetInfosDBInstanceNetInfo{info("public")}))
	assert.False(t, rdsHasPublicEndpoint([]*rdsclient.DescribeDBInstanceNetInfoResponseBodyDBInstanceNetInfosDBInstanceNetInfo{info("Private"), info("Inner")}))
	assert.False(t, rdsHasPublicEndpoint([]*rdsclient.DescribeDBInstanceNetInfoResponseBodyDBInstanceNetInfosDBInstanceNetInfo{nil, {}}))
	assert.False(t, rdsHasPublicEndpoint(nil))
}

// TestRdsNetInfoDecode checks that the IP type survives decoding a
// DescribeDBInstanceNetInfo response.
func TestRdsNetInfoDecode(t *testing.T) {
	// Synthetic: shape from the DescribeDBInstanceNetInfo API reference.
	raw := `{"DBInstanceNetInfos":{"DBInstanceNetInfo":[
		{"ConnectionString":"rm-x.mysql.rds.aliyuncs.com","IPType":"Private"},
		{"ConnectionString":"rm-x.mysql.rds.aliyuncs.com","IPType":"Public","IPAddress":"203.0.113.10"}]}}`
	var body rdsclient.DescribeDBInstanceNetInfoResponseBody
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	require.NotNil(t, body.DBInstanceNetInfos)
	assert.True(t, rdsHasPublicEndpoint(body.DBInstanceNetInfos.DBInstanceNetInfo))
}

// TestRdsPublicConnectionStrings covers the filter behind
// publicConnectionStrings: only endpoints of IP type Public are listed.
func TestRdsPublicConnectionStrings(t *testing.T) {
	ep := func(host, ipType string) *rdsclient.DescribeDBInstanceNetInfoResponseBodyDBInstanceNetInfosDBInstanceNetInfo {
		return &rdsclient.DescribeDBInstanceNetInfoResponseBodyDBInstanceNetInfosDBInstanceNetInfo{ConnectionString: new(host), IPType: new(ipType)}
	}
	// Synthetic: IP types as the DescribeDBInstanceNetInfo reference lists them.
	got := rdsPublicConnectionStrings([]*rdsclient.DescribeDBInstanceNetInfoResponseBodyDBInstanceNetInfosDBInstanceNetInfo{
		ep("rm-x.mysql.rds.aliyuncs.com", "Private"),
		ep("rm-x-pub.mysql.rds.aliyuncs.com", "Public"),
		ep("rm-x-classic.mysql.rds.aliyuncs.com", "Inner"),
		nil,
	})
	assert.Equal(t, []string{"rm-x-pub.mysql.rds.aliyuncs.com"}, got)
	assert.Empty(t, rdsPublicConnectionStrings(nil))
}

// TestRdsOptionalString covers the reader behind tlsVersion and caType, where
// an omitted or empty value must stay null instead of reading as a setting.
func TestRdsOptionalString(t *testing.T) {
	// Synthetic: no live instance was available.
	assert.Nil(t, rdsOptionalString(nil))
	assert.Nil(t, rdsOptionalString(new("")))
	assert.Nil(t, rdsOptionalString(new("  ")))
	assert.Equal(t, new("1.2"), rdsOptionalString(new(" 1.2 ")))
}

// TestRdsSSLDecode decodes DescribeDBInstanceSSL responses through the SDK's
// JSON tags and reads them the way the SSL accessors do, one shape per engine
// family, since each engine reports a different subset of the fields.
func TestRdsSSLDecode(t *testing.T) {
	decode := func(t *testing.T, raw string) *rdsclient.DescribeDBInstanceSSLResponseBody {
		var body rdsclient.DescribeDBInstanceSSLResponseBody
		require.NoError(t, json.Unmarshal([]byte(raw), &body))
		return &body
	}

	t.Run("SQL Server reports TLS version and forced encryption", func(t *testing.T) {
		// Synthetic: values from the DescribeDBInstanceSSL API reference
		// examples; no live instance was available.
		body := decode(t, `{"SSLEnabled":"Yes","SSLExpireTime":"2025-06-16T08:16:43Z",
			"ForceEncryption":"1","TlsVersion":"1.1","RequireUpdate":"No",
			"ConnectionString":"rm-bp162dfr55g47****.sqlserver.rds.aliyuncs.com"}`)
		assert.Equal(t, new("1.1"), rdsOptionalString(body.TlsVersion))
		assert.Equal(t, new(true), rdsTwoState(body.ForceEncryption))
		assert.Equal(t, new(false), rdsTwoState(body.RequireUpdate))
		assert.Nil(t, rdsOptionalString(body.CAType))
		assert.Nil(t, rdsOptionalString(body.ClientCACert))
		want := time.Date(2025, 6, 16, 8, 16, 43, 0, time.UTC)
		got := rdsParseTime(body.SSLExpireTime)
		require.NotNil(t, got)
		assert.True(t, want.Equal(*got))
	})

	t.Run("SQL Server with forced encryption off", func(t *testing.T) {
		// Synthetic: ForceEncryption is documented as 1 or 0.
		body := decode(t, `{"SSLEnabled":"Yes","ForceEncryption":"0","TlsVersion":"1.2"}`)
		assert.Equal(t, new(false), rdsTwoState(body.ForceEncryption))
	})

	t.Run("PostgreSQL reports CA type, client CA and numeric update flag", func(t *testing.T) {
		// Synthetic: PostgreSQL shape from the API reference; no live instance
		// was available.
		body := decode(t, `{"SSLEnabled":"on","CAType":"custom","ACL":"verify-full",
			"ClientCACert":"-----BEGIN CERTIFICATE-----MIID*****viXk=-----END CERTIFICATE-----",
			"RequireUpdate":"1","SSLExpireTime":"2027-01-02T03:04:05Z"}`)
		assert.Equal(t, new("custom"), rdsOptionalString(body.CAType))
		assert.NotNil(t, rdsOptionalString(body.ClientCACert))
		assert.Equal(t, new(true), rdsTwoState(body.RequireUpdate))
		assert.Nil(t, rdsTwoState(body.ForceEncryption))
		assert.Nil(t, rdsOptionalString(body.TlsVersion))
	})

	t.Run("MySQL with SSL off reports no optional fields", func(t *testing.T) {
		// Synthetic: SSL disabled, no certificate issued.
		body := decode(t, `{"SSLEnabled":"No","RequireUpdate":"No","SSLExpireTime":""}`)
		assert.Nil(t, rdsParseTime(body.SSLExpireTime))
		assert.Nil(t, rdsTwoState(body.ForceEncryption))
		assert.Nil(t, rdsOptionalString(body.CAType))
	})
}

func TestRdsBackupPolicySparseRetentionDecode(t *testing.T) {
	t.Run("reported", func(t *testing.T) {
		// Synthetic: field names and example values from the
		// DescribeBackupPolicy API reference; no target showed this.
		body := `{"BackupRetentionPeriod":7,"HighFrequencyBackupRetentionPeriod":3,"IncrementBackupRetentionPeriod":10,"DisablePublicAccess":true}`
		var resp rdsclient.DescribeBackupPolicyResponseBody
		require.NoError(t, json.Unmarshal([]byte(body), &resp))
		p := rdsBackupPolicyFrom(&resp)
		assert.Equal(t, new(int64(3)), p.highFrequencyBackupRetentionDays)
		assert.Equal(t, new(int64(10)), p.incrementalBackupRetentionDays)
		assert.Equal(t, new(true), p.publicDownloadDisabled)
	})

	t.Run("public download allowed", func(t *testing.T) {
		// Synthetic: false is a stated value and must not read as null; no
		// target showed this.
		var resp rdsclient.DescribeBackupPolicyResponseBody
		require.NoError(t, json.Unmarshal([]byte(`{"DisablePublicAccess":false}`), &resp))
		assert.Equal(t, new(false), rdsBackupPolicyFrom(&resp).publicDownloadDisabled)
	})

	t.Run("not reported", func(t *testing.T) {
		// Synthetic: no target showed this.
		var resp rdsclient.DescribeBackupPolicyResponseBody
		require.NoError(t, json.Unmarshal([]byte(`{"BackupRetentionPeriod":7}`), &resp))
		p := rdsBackupPolicyFrom(&resp)
		assert.Nil(t, p.highFrequencyBackupRetentionDays)
		assert.Nil(t, p.incrementalBackupRetentionDays)
		assert.Nil(t, p.publicDownloadDisabled)
	})
}

// TestRdsCrossBackupPolicyFromDecode pins the DescribeInstanceCrossBackupPolicy
// field names and the null-when-unreported contract: an instance that reports
// nothing must not read as "cross-region backup off", and still less as on.
func TestRdsCrossBackupPolicyFromDecode(t *testing.T) {
	t.Run("enabled", func(t *testing.T) {
		// Synthetic: field names and example values from the
		// DescribeInstanceCrossBackupPolicy API reference; no live instance
		// was available.
		body := `{"BackupEnabled":"Enable","BackupEnabledTime":"2019-06-12T05:44:21Z","CrossBackupRegion":"cn-shanghai","CrossBackupType":"1","DBInstanceId":"rm-example","LogBackupEnabled":"Disable","RegionId":"cn-hangzhou","RetentType":1,"Retention":15}`
		var resp rdsclient.DescribeInstanceCrossBackupPolicyResponseBody
		require.NoError(t, json.Unmarshal([]byte(body), &resp))
		p := rdsCrossBackupPolicyFrom(&resp)

		assert.Equal(t, new(true), p.enabled)
		assert.Equal(t, new(false), p.logEnabled)
		assert.Equal(t, new("cn-shanghai"), p.region)
		assert.Equal(t, new(int64(15)), p.retentionDays)
		require.NotNil(t, p.enabledAt)
		assert.Equal(t, time.Date(2019, 6, 12, 5, 44, 21, 0, time.UTC), p.enabledAt.UTC())
	})

	t.Run("disabled without destination", func(t *testing.T) {
		// Synthetic: a policy that is off, with the destination sent empty and
		// no retention or enable time; the empty values must read as null.
		body := `{"BackupEnabled":"Disable","LogBackupEnabled":"Disable","CrossBackupRegion":"","BackupEnabledTime":""}`
		var resp rdsclient.DescribeInstanceCrossBackupPolicyResponseBody
		require.NoError(t, json.Unmarshal([]byte(body), &resp))
		p := rdsCrossBackupPolicyFrom(&resp)

		assert.Equal(t, new(false), p.enabled)
		assert.Equal(t, new(false), p.logEnabled)
		assert.Nil(t, p.region)
		assert.Nil(t, p.retentionDays)
		assert.Nil(t, p.enabledAt)
	})

	t.Run("nothing reported", func(t *testing.T) {
		// Synthetic: a response that carries only the request id, and an
		// absent body. Neither may claim a state.
		var resp rdsclient.DescribeInstanceCrossBackupPolicyResponseBody
		require.NoError(t, json.Unmarshal([]byte(`{"RequestId":"example"}`), &resp))
		for _, p := range []*rdsCrossBackupPolicy{rdsCrossBackupPolicyFrom(&resp), rdsCrossBackupPolicyFrom(nil)} {
			assert.Nil(t, p.enabled)
			assert.Nil(t, p.logEnabled)
			assert.Nil(t, p.region)
			assert.Nil(t, p.retentionDays)
			assert.Nil(t, p.enabledAt)
		}
	})
}

// TestRdsMinorVersionAutoUpgrade covers the Auto/Manual decoder. An absent or
// unrecognised value must stay nil: reading it as true would report automatic
// engine fixes on an instance that never said so.
func TestRdsMinorVersionAutoUpgrade(t *testing.T) {
	// Synthetic: Auto and Manual are the two values the RDS API reference
	// documents; the rest are edge cases no instance showed.
	assert.Equal(t, new(true), rdsMinorVersionAutoUpgrade(new("Auto")))
	assert.Equal(t, new(false), rdsMinorVersionAutoUpgrade(new("Manual")))
	assert.Equal(t, new(true), rdsMinorVersionAutoUpgrade(new(" auto ")))
	assert.Nil(t, rdsMinorVersionAutoUpgrade(nil))
	assert.Nil(t, rdsMinorVersionAutoUpgrade(new("")))
	assert.Nil(t, rdsMinorVersionAutoUpgrade(new("Scheduled")))
}

// TestRdsInstanceAttributeMaintenanceDecode checks that the struct tags of the
// upgrade method, maintenance window and read-only instance list match the
// documented response field names, so a renamed tag cannot silently turn the
// fields null or the list empty.
func TestRdsInstanceAttributeMaintenanceDecode(t *testing.T) {
	t.Run("primary with read-only instances", func(t *testing.T) {
		// Synthetic: response shape from the DescribeDBInstanceAttribute API
		// reference, with invented ids. One id repeats and one is empty.
		body := `{"Items":{"DBInstanceAttribute":[{"DBInstanceId":"rm-primary","AutoUpgradeMinorVersion":"Manual","MaintainTime":"18:00Z-22:00Z","ReadOnlyDBInstanceIds":{"ReadOnlyDBInstanceId":[{"DBInstanceId":"rr-one"},{"DBInstanceId":"rr-two"},{"DBInstanceId":"rr-one"},{"DBInstanceId":""}]}}]}}`
		var resp rdsclient.DescribeDBInstanceAttributeResponseBody
		require.NoError(t, json.Unmarshal([]byte(body), &resp))
		require.Len(t, resp.Items.DBInstanceAttribute, 1)
		attr := resp.Items.DBInstanceAttribute[0]

		assert.Equal(t, new(false), rdsMinorVersionAutoUpgrade(attr.AutoUpgradeMinorVersion))
		assert.Equal(t, new("18:00Z-22:00Z"), rdsOptionalString(attr.MaintainTime))
		assert.Equal(t, []string{"rr-one", "rr-two"}, rdsReadOnlyInstanceIds(attr))
	})

	t.Run("nothing reported", func(t *testing.T) {
		// Synthetic: an instance without read-only instances, and no detail.
		var resp rdsclient.DescribeDBInstanceAttributeResponseBody
		require.NoError(t, json.Unmarshal([]byte(`{"Items":{"DBInstanceAttribute":[{"DBInstanceId":"rm-primary","ReadOnlyDBInstanceIds":{"ReadOnlyDBInstanceId":[]}}]}}`), &resp))
		attr := resp.Items.DBInstanceAttribute[0]

		assert.Nil(t, rdsMinorVersionAutoUpgrade(attr.AutoUpgradeMinorVersion))
		assert.Nil(t, rdsOptionalString(attr.MaintainTime))
		assert.Empty(t, rdsReadOnlyInstanceIds(attr))
		assert.Empty(t, rdsReadOnlyInstanceIds(nil))
	})
}

// rdsAccountsPage builds one DescribeAccounts page of n accounts named
// prefix-0 to prefix-(n-1), with the given total.
func rdsAccountsPage(prefix string, n int, total *int32) *rdsclient.DescribeAccountsResponseBody {
	items := make([]*rdsclient.DescribeAccountsResponseBodyAccountsDBInstanceAccount, 0, n)
	for i := range n {
		items = append(items, &rdsclient.DescribeAccountsResponseBodyAccountsDBInstanceAccount{
			AccountName: new(prefix + "-" + strconv.Itoa(i)),
		})
	}
	return &rdsclient.DescribeAccountsResponseBody{
		Accounts:         &rdsclient.DescribeAccountsResponseBodyAccounts{DBInstanceAccount: items},
		TotalRecordCount: total,
	}
}

// TestRdsListAccounts covers the DescribeAccounts page walk: it has to read
// every page, stop without an extra call once the total is covered, and end on
// a service that never reports a usable total.
func TestRdsListAccounts(t *testing.T) {
	size := int(rdsAccountsPageSize)

	t.Run("single short page", func(t *testing.T) {
		// Synthetic: an instance with three accounts; no live instance was
		// available.
		var pages []int32
		got, err := rdsListAccounts(func(page int32) (*rdsclient.DescribeAccountsResponseBody, error) {
			pages = append(pages, page)
			return rdsAccountsPage("a", 3, new(int32(3))), nil
		})
		require.NoError(t, err)
		assert.Len(t, got, 3)
		assert.Equal(t, []int32{1}, pages)
	})

	t.Run("second page is read", func(t *testing.T) {
		// Synthetic: one full page followed by a page of five.
		var pages []int32
		got, err := rdsListAccounts(func(page int32) (*rdsclient.DescribeAccountsResponseBody, error) {
			pages = append(pages, page)
			if page == 1 {
				return rdsAccountsPage("p1", size, new(int32(size+5))), nil
			}
			return rdsAccountsPage("p2", 5, new(int32(size+5))), nil
		})
		require.NoError(t, err)
		require.Len(t, got, size+5)
		assert.Equal(t, []int32{1, 2}, pages)
		assert.Equal(t, "p2-4", *got[size+4].AccountName)
	})

	t.Run("total equal to one full page ends the walk", func(t *testing.T) {
		// Synthetic: exactly one full page; the total says there is no second.
		calls := 0
		got, err := rdsListAccounts(func(page int32) (*rdsclient.DescribeAccountsResponseBody, error) {
			calls++
			return rdsAccountsPage("a", size, new(int32(size))), nil
		})
		require.NoError(t, err)
		assert.Len(t, got, size)
		assert.Equal(t, 1, calls)
	})

	t.Run("full page without a total reads on until an empty page", func(t *testing.T) {
		// Synthetic: a response that omits TotalRecordCount.
		calls := 0
		got, err := rdsListAccounts(func(page int32) (*rdsclient.DescribeAccountsResponseBody, error) {
			calls++
			if page == 1 {
				return rdsAccountsPage("a", size, nil), nil
			}
			return rdsAccountsPage("b", 0, nil), nil
		})
		require.NoError(t, err)
		assert.Len(t, got, size)
		assert.Equal(t, 2, calls)
	})

	t.Run("a service that always answers a full page is bounded", func(t *testing.T) {
		// Synthetic: a stuck listing that repeats the same full page with a
		// total it never reaches.
		calls := 0
		_, err := rdsListAccounts(func(page int32) (*rdsclient.DescribeAccountsResponseBody, error) {
			calls++
			return rdsAccountsPage("a", size, new(int32(1<<30))), nil
		})
		require.NoError(t, err)
		assert.Equal(t, rdsAccountsMaxPages, calls)
	})

	t.Run("an error on a later page fails the list", func(t *testing.T) {
		// Synthetic: the second page is refused; a partial list must not be
		// returned as the instance's accounts.
		refused := errors.New("refused")
		got, err := rdsListAccounts(func(page int32) (*rdsclient.DescribeAccountsResponseBody, error) {
			if page == 1 {
				return rdsAccountsPage("a", size, new(int32(size*2))), nil
			}
			return nil, refused
		})
		assert.ErrorIs(t, err, refused)
		assert.Nil(t, got)
	})

	t.Run("absent body", func(t *testing.T) {
		// Synthetic: a response without a body or without an account list.
		got, err := rdsListAccounts(func(page int32) (*rdsclient.DescribeAccountsResponseBody, error) {
			return nil, nil
		})
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}

// TestRdsAccountPrivileged covers the privileged predicate. An unknown type
// has to stay nil: reading it as false would hide an account with rights
// nobody classified.
func TestRdsAccountPrivileged(t *testing.T) {
	// Synthetic: the three account types named by the DescribeAccounts API
	// reference, plus values no reference names; no live instance was
	// available.
	assert.Equal(t, new(true), rdsAccountPrivileged(new("Super")))
	assert.Equal(t, new(true), rdsAccountPrivileged(new("Sysadmin")))
	assert.Equal(t, new(true), rdsAccountPrivileged(new(" super ")))
	assert.Equal(t, new(false), rdsAccountPrivileged(new("Normal")))
	assert.Nil(t, rdsAccountPrivileged(new("Global")))
	assert.Nil(t, rdsAccountPrivileged(new("")))
	assert.Nil(t, rdsAccountPrivileged(nil))
}

func TestRdsPrivExceeded(t *testing.T) {
	// Synthetic: PrivExceeded is documented as 1 or 0; other values and an
	// absent value must not claim a state.
	assert.Equal(t, new(true), rdsPrivExceeded(new("1")))
	assert.Equal(t, new(false), rdsPrivExceeded(new("0")))
	assert.Nil(t, rdsPrivExceeded(new("")))
	assert.Nil(t, rdsPrivExceeded(new("true")))
	assert.Nil(t, rdsPrivExceeded(nil))
}

// TestRdsAccountArgsDecode decodes DescribeAccounts records through the SDK's
// JSON tags and maps them the way the accounts accessor does, so a mistyped
// tag or key shows up as a wrong field value.
func TestRdsAccountArgsDecode(t *testing.T) {
	decode := func(t *testing.T, raw string) *rdsclient.DescribeAccountsResponseBodyAccountsDBInstanceAccount {
		var body rdsclient.DescribeAccountsResponseBody
		require.NoError(t, json.Unmarshal([]byte(raw), &body))
		require.NotNil(t, body.Accounts)
		require.Len(t, body.Accounts.DBInstanceAccount, 1)
		return body.Accounts.DBInstanceAccount[0]
	}

	t.Run("standard account with database grants", func(t *testing.T) {
		// Synthetic: field names from the DescribeAccounts response model; no
		// live instance was available.
		acct := decode(t, `{"Accounts":{"DBInstanceAccount":[{"AccountName":"app_user",
			"AccountType":"Normal","AccountStatus":"Available","AccountDescription":"application",
			"PrivExceeded":"0","DBInstanceId":"rm-example",
			"DatabasePrivileges":{"DatabasePrivilege":[
				{"DBName":"orders","AccountPrivilege":"ReadWrite","AccountPrivilegeDetail":"SELECT,INSERT,UPDATE,DELETE"},
				{"DBName":"reports","AccountPrivilege":"ReadOnly","AccountPrivilegeDetail":"SELECT"},
				{"DBName":"","AccountPrivilege":"ReadOnly"}]}}]}}`)
		args := rdsAccountArgs("rm-example", acct)

		assert.Equal(t, "rm-example/account/app_user", args["__id"].Value)
		assert.Equal(t, "app_user", args["name"].Value)
		assert.Equal(t, "Normal", args["type"].Value)
		assert.Equal(t, false, args["privileged"].Value)
		assert.Equal(t, "Available", args["status"].Value)
		assert.Equal(t, "application", args["description"].Value)
		assert.Equal(t, false, args["privilegesExceeded"].Value)
		assert.Equal(t, []any{
			map[string]any{"database": "orders", "privilege": "ReadWrite", "privilegeDetail": "SELECT,INSERT,UPDATE,DELETE"},
			map[string]any{"database": "reports", "privilege": "ReadOnly", "privilegeDetail": "SELECT"},
		}, args["databasePrivileges"].Value)
		_, hasID := args["id"]
		assert.False(t, hasID)
	})

	t.Run("privileged account that exceeds its privileges", func(t *testing.T) {
		// Synthetic: a Super account flagged by PrivExceeded, with no
		// per-database grants.
		acct := decode(t, `{"Accounts":{"DBInstanceAccount":[{"AccountName":"dba",
			"AccountType":"Super","AccountStatus":"Available","PrivExceeded":"1"}]}}`)
		args := rdsAccountArgs("rm-example", acct)

		assert.Equal(t, true, args["privileged"].Value)
		assert.Equal(t, true, args["privilegesExceeded"].Value)
		assert.Empty(t, args["databasePrivileges"].Value)
		assert.Nil(t, args["description"].Value)
	})

	t.Run("unreported type and privilege state are null", func(t *testing.T) {
		// Synthetic: a record that carries only the name and status.
		acct := decode(t, `{"Accounts":{"DBInstanceAccount":[{"AccountName":"svc","AccountStatus":"Unavailable"}]}}`)
		args := rdsAccountArgs("rm-example", acct)

		assert.Nil(t, args["privileged"].Value)
		assert.Nil(t, args["privilegesExceeded"].Value)
		assert.Nil(t, args["type"].Value)
		assert.Equal(t, "Unavailable", args["status"].Value)
	})

	t.Run("same account name on two instances has two ids", func(t *testing.T) {
		// Synthetic: the id must carry the instance, or the second instance's
		// account would read the first one's values from the cache.
		assert.NotEqual(t, rdsAccountID("rm-one", "root"), rdsAccountID("rm-two", "root"))
	})
}

// TestRdsStorageEncryptionFromDecode pins how a DescribeDBInstanceEncryptionKey
// response becomes the disk encryption key and the storageEncrypted predicate.
func TestRdsStorageEncryptionFromDecode(t *testing.T) {
	decode := func(t *testing.T, raw string) *rdsStorageEncryption {
		var body rdsclient.DescribeDBInstanceEncryptionKeyResponseBody
		require.NoError(t, json.Unmarshal([]byte(raw), &body))
		return rdsStorageEncryptionFrom(&body)
	}

	t.Run("key reported at the top level", func(t *testing.T) {
		// Synthetic: field names from the DescribeDBInstanceEncryptionKey
		// response model, placeholder key id; no live instance was available.
		enc := decode(t, `{"EncryptionKey":"key-example-0001","EncryptionKeyStatus":"Enabled","Origin":"Aliyun_KMS","KeyUsage":"ENCRYPT/DECRYPT"}`)
		assert.Equal(t, "key-example-0001", enc.keyID)
		assert.Equal(t, new(true), enc.encrypted())
	})

	t.Run("no key reported means not encrypted", func(t *testing.T) {
		// Synthetic: an answer that names no key, once absent and once empty.
		for _, raw := range []string{`{"RequestId":"example"}`, `{"EncryptionKey":"  "}`} {
			enc := decode(t, raw)
			assert.Empty(t, enc.keyID)
			assert.Equal(t, new(false), enc.encrypted())
		}
	})

	t.Run("key list picks the disk encryption key over the TDE key", func(t *testing.T) {
		// Synthetic: an instance with both TDE and disk encryption, the TDE
		// key listed first and echoed at the top level.
		enc := decode(t, `{"EncryptionKey":"key-example-tde","EncryptionKeyList":[
			{"EncryptionKey":"key-example-tde","UsedBy":"TDE","KeyType":"CMK"},
			{"EncryptionKey":"key-example-disk","UsedBy":"DiskEncryption","KeyType":"CMK"}]}`)
		assert.Equal(t, "key-example-disk", enc.keyID)
		assert.Equal(t, new(true), enc.encrypted())
	})

	t.Run("key list with only a TDE key is not disk encryption", func(t *testing.T) {
		// Synthetic: TDE on, disks not encrypted. The top-level key is the TDE
		// key and must not be read as the disk key.
		enc := decode(t, `{"EncryptionKey":"key-example-tde","EncryptionKeyList":[
			{"EncryptionKey":"key-example-tde","UsedBy":"TDE","KeyType":"CMK"}]}`)
		assert.Empty(t, enc.keyID)
		assert.Equal(t, new(false), enc.encrypted())
	})

	t.Run("service-managed disk key still counts as encrypted", func(t *testing.T) {
		// Synthetic: a ServiceKey entry. Whether the key can be read from KMS
		// does not enter the predicate.
		enc := decode(t, `{"EncryptionKeyList":[{"EncryptionKey":"key-example-service","UsedBy":"DiskEncryption","KeyType":"ServiceKey"}]}`)
		assert.Equal(t, "key-example-service", enc.keyID)
		assert.Equal(t, new(true), enc.encrypted())
	})

	t.Run("key list without usage labels falls back to the top level", func(t *testing.T) {
		// Synthetic: list entries that carry no UsedBy.
		enc := decode(t, `{"EncryptionKey":"key-example-0001","EncryptionKeyList":[{"EncryptionKey":"key-example-0002"}]}`)
		assert.Equal(t, "key-example-0001", enc.keyID)
	})

	t.Run("absent body is null, not false", func(t *testing.T) {
		// Synthetic: a response without a body, and a state never fetched.
		enc := rdsStorageEncryptionFrom(nil)
		assert.Nil(t, enc.encrypted())
		var none *rdsStorageEncryption
		assert.Nil(t, none.encrypted())
	})
}

func TestRdsKmsKeyLookupRefused(t *testing.T) {
	// Synthetic: KMS refuses DescribeKey for lack of permission; the accessor
	// must return the error and not report "no key".
	assert.ErrorIs(t, rdsKmsKeyLookupRefused(teaErr(403, "Forbidden.NoPermission")), llx.ErrForbidden)
	// Synthetic: throttled and unavailable lookups are errors too.
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(rdsKmsKeyLookupRefused(teaErr(429, "Throttling"))))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(rdsKmsKeyLookupRefused(teaErr(503, "ServiceUnavailable"))))
	// Synthetic: a key KMS does not find is not a refusal, so the field is null.
	assert.NoError(t, rdsKmsKeyLookupRefused(teaErr(404, "Forbidden.KeyNotFound")))
	// Synthetic: the not-found error the key init returns, and no error at all.
	assert.NoError(t, rdsKmsKeyLookupRefused(errors.New(`alicloud.kms.key "k" not found in region "r"`)))
	assert.NoError(t, rdsKmsKeyLookupRefused(nil))
}
