// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestIPAccessOpenToAllIps(t *testing.T) {
	src := func(sources ...string) []apiIPAccess {
		out := make([]apiIPAccess, 0, len(sources))
		for _, s := range sources {
			out = append(out, apiIPAccess{Source: s})
		}
		return out
	}
	// Synthetic: allow-list shapes the ClickHouse Cloud API accepts; no live
	// service was read for these.
	cases := []struct {
		name string
		list []apiIPAccess
		want bool
	}{
		{"any v4", src("0.0.0.0/0"), true},
		{"any v6", src("::/0"), true},
		{"v4 halves together", src("0.0.0.0/1", "128.0.0.0/1"), true},
		{"v6 halves together", src("::/1", "8000::/1"), true},
		{"one v4 half", src("0.0.0.0/1"), false},
		{"most of the internet is not every address", src("0.0.0.0/1", "128.0.0.0/2"), false},
		{"office range", src("203.0.113.0/24", "10.0.0.0/8"), false},
		{"single host", src("198.51.100.7"), false},
		{"unreadable entry", src("not-an-ip"), false},
		{"empty", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ipAccessOpenToAllIps(c.list); got != c.want {
				t.Errorf("ipAccessOpenToAllIps(%v) = %v, want %v", c.list, got, c.want)
			}
		})
	}
}

// Synthetic: services shaped after the Service and
// TransparentDataEncryptionAzureKey schemas of the ClickHouse Cloud OpenAPI
// spec (https://api.clickhouse.cloud/v1); no live service was read.
func TestServiceEncryptionAtRest(t *testing.T) {
	runtime := newFakeRuntime(t, map[string]string{
		"/organizations/org1": `{"result":{"id":"org1","name":"o"}}`,
		"/organizations/org1/services": `{"result":[
			{"id":"aws","name":"aws","provider":"aws","hasTransparentDataEncryption":true,
				"transparentDataEncryptionKeyId":"tde-key-1",
				"encryptionRoleId":"arn:aws:iam::111122223333:role/tde",
				"encryptionKey":"arn:aws:kms:us-east-1:111122223333:key/abcd",
				"encryptionAssumedRoleIdentifier":"arn:aws:iam::111122223333:role/disk"},
			{"id":"azure","name":"azure","provider":"azure","hasTransparentDataEncryption":true,
				"transparentDataEncryptionAzureKey":{"keyVaultUri":"https://my-vault.vault.azure.net","keyName":"my-tde-key","keyTenantId":"00000000-0000-0000-0000-000000000001"}},
			{"id":"plain","name":"plain","provider":"gcp","hasTransparentDataEncryption":false,
				"encryptionKey":"","transparentDataEncryptionAzureKey":null}]}`,
	})
	org, err := NewResource(runtime, "clickhousecloud.organization", map[string]*llx.RawData{})
	if err != nil {
		t.Fatal(err)
	}
	services := org.(*mqlClickhousecloudOrganization).GetServices()
	if services.Error != nil || len(services.Data) != 3 {
		t.Fatalf("services = %v, %v", services.Data, services.Error)
	}
	svc := func(i int) *mqlClickhousecloudService { return services.Data[i].(*mqlClickhousecloudService) }
	str := func(t *testing.T, name string, f plugin.TValue[string], want string) {
		t.Helper()
		if f.IsNull() || f.Data != want {
			t.Errorf("%s = %q (null %v), want %q", name, f.Data, f.IsNull(), want)
		}
	}
	null := func(t *testing.T, name string, f plugin.TValue[string]) {
		t.Helper()
		if !f.IsNull() {
			t.Errorf("%s = %q, want null", name, f.Data)
		}
	}

	t.Run("aws keys", func(t *testing.T) {
		s := svc(0)
		str(t, "transparentDataEncryptionKeyId", s.TransparentDataEncryptionKeyId, "tde-key-1")
		str(t, "encryptionRoleId", s.EncryptionRoleId, "arn:aws:iam::111122223333:role/tde")
		str(t, "encryptionKey", s.EncryptionKey, "arn:aws:kms:us-east-1:111122223333:key/abcd")
		str(t, "encryptionAssumedRoleIdentifier", s.EncryptionAssumedRoleIdentifier, "arn:aws:iam::111122223333:role/disk")
		null(t, "transparentDataEncryptionAzureKeyVaultUri", s.TransparentDataEncryptionAzureKeyVaultUri)
		null(t, "transparentDataEncryptionAzureKeyName", s.TransparentDataEncryptionAzureKeyName)
		null(t, "transparentDataEncryptionAzureKeyTenantId", s.TransparentDataEncryptionAzureKeyTenantId)
	})

	t.Run("azure key vault key", func(t *testing.T) {
		s := svc(1)
		str(t, "transparentDataEncryptionAzureKeyVaultUri", s.TransparentDataEncryptionAzureKeyVaultUri, "https://my-vault.vault.azure.net")
		str(t, "transparentDataEncryptionAzureKeyName", s.TransparentDataEncryptionAzureKeyName, "my-tde-key")
		str(t, "transparentDataEncryptionAzureKeyTenantId", s.TransparentDataEncryptionAzureKeyTenantId, "00000000-0000-0000-0000-000000000001")
		null(t, "transparentDataEncryptionKeyId", s.TransparentDataEncryptionKeyId)
		null(t, "encryptionKey", s.EncryptionKey)
	})

	t.Run("no customer key: absent, empty and null all read as null", func(t *testing.T) {
		s := svc(2)
		null(t, "transparentDataEncryptionKeyId", s.TransparentDataEncryptionKeyId)
		null(t, "encryptionRoleId", s.EncryptionRoleId)
		null(t, "encryptionKey", s.EncryptionKey)
		null(t, "encryptionAssumedRoleIdentifier", s.EncryptionAssumedRoleIdentifier)
		null(t, "transparentDataEncryptionAzureKeyVaultUri", s.TransparentDataEncryptionAzureKeyVaultUri)
		null(t, "transparentDataEncryptionAzureKeyName", s.TransparentDataEncryptionAzureKeyName)
		null(t, "transparentDataEncryptionAzureKeyTenantId", s.TransparentDataEncryptionAzureKeyTenantId)
	})
}
