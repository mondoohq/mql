// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"google.golang.org/protobuf/proto"
)

var cloudCredentialFields = []string{"kind", "file", "name", "keyId", "principal", "account", "tenant", "roleArn", "server", "hasSecret", "expiresAt"}

const cloudCredentialSentinel = "MQLSECRET-"

var cloudCredentialMarker = regexp.MustCompile(`@(json|yaml|ini|secret)(?::([A-Za-z_-]+))?@`)

// cloudCredentialFixture expands the markers of a fixture template, as the
// cloudcreds tests do: the committed templates hold no secret-shaped value,
// and each `@json:key@`, `@yaml:key@`, `@ini:key@` or `@secret@` becomes a
// key with a sentinel value, or a bare sentinel.
func cloudCredentialFixture(tmpl []byte) []byte {
	n := 0
	return cloudCredentialMarker.ReplaceAllFunc(tmpl, func(m []byte) []byte {
		n++
		sub := cloudCredentialMarker.FindSubmatch(m)
		key, secret := string(sub[2]), fmt.Sprintf("%s%d", cloudCredentialSentinel, n)
		switch string(sub[1]) {
		case "json":
			return []byte(strconv.Quote(key) + ": " + strconv.Quote(secret))
		case "yaml":
			return []byte(key + ": " + secret)
		case "ini":
			return []byte(key + " = " + secret)
		}
		return []byte(secret)
	})
}

func writeCloudCredentialFixture(t *testing.T, fs afero.Fs, src, dst string) {
	t.Helper()
	b, err := os.ReadFile("cloudcreds/testdata/" + src)
	require.NoError(t, err)
	writeMemFSFile(t, fs, dst, cloudCredentialFixture(b))
}

const gcloudADCFile = gcloudConfigDir + "/" + gcloudADCName

// cloudCredentialHomeAt copies the cloudcreds fixtures into the layout of a
// home directory. Synthetic: the fixtures are hand-written, see
// cloudcreds/cloudcreds_test.go.
func cloudCredentialHomeAt(t *testing.T, home string) afero.Fs {
	t.Helper()
	mem := afero.NewMemMapFs()
	for src, dst := range map[string]string{
		"aws/credentials":                                 awsCredentialsFile,
		"aws/config":                                      awsConfigFile,
		"aws/sso/cache/0123456789abcdef.json":             awsSSOCacheDir + "/0123456789abcdef.json",
		"aws/sso/cache/botocore-client-id-us-east-1.json": awsSSOCacheDir + "/botocore-client-id-us-east-1.json",
		"gcloud/service_account.json":                     gcloudADCFile,
		"azure/azureProfile.json":                         azureProfileFile,
		"azure/msal_token_cache.json":                     azureMSALCacheFile,
		"azure/service_principal_entries.json":            azureServicePrincipals,
		"kube/config":                                     kubeconfigFile,
		"docker/config.json":                              dockerConfigFile,
	} {
		writeCloudCredentialFixture(t, mem, src, home+"/"+dst)
	}
	return mem
}

func cloudCredentialHome(t *testing.T) afero.Fs {
	return cloudCredentialHomeAt(t, "/home/alice")
}

func cloudCredentialUserOn(t *testing.T, fs afero.Fs, home string, platform *inventory.Platform) *mqlUser {
	t.Helper()
	runtime := memFSRuntimeOn(t, fs, platform)
	u, err := CreateResource(runtime, "user", map[string]*llx.RawData{
		"name": llx.StringData("alice"),
		"uid":  llx.IntData(1000),
		"home": llx.StringData(home),
	})
	require.NoError(t, err)
	return u.(*mqlUser)
}

func cloudCredentialUser(t *testing.T, fs afero.Fs, home string) *mqlUser {
	return cloudCredentialUserOn(t, fs, home, &inventory.Platform{Name: "debian", Family: []string{"linux", "unix", "os"}})
}

func cloudCredentialList(t *testing.T, fs afero.Fs, home string) []*mqlUserCloudCredential {
	t.Helper()
	list, err := cloudCredentialUser(t, fs, home).cloudCredentials()
	require.NoError(t, err)
	res := make([]*mqlUserCloudCredential, 0, len(list))
	for _, r := range list {
		res = append(res, r.(*mqlUserCloudCredential))
	}
	return res
}

// The number of entries of the fixture home: 9 AWS profiles, 1 SSO session
// (the client registration is skipped), 1 gcloud, 3 Azure subscriptions, 1
// cached Azure account and 1 stored service principal, 4 contexts and 1
// user without one, 7 registries.
const cloudCredentialFixtureEntries = 28

// Synthetic: the whole list over every fixture.
func TestUserCloudCredentials(t *testing.T) {
	list := cloudCredentialList(t, cloudCredentialHome(t), "/home/alice")

	type row struct{ kind, name, keyID, server, file string }
	got := []row{}
	ids := map[string]bool{}
	for _, c := range list {
		got = append(got, row{c.Kind.Data, c.Name.Data, c.KeyId.Data, c.Server.Data, c.File.Data.Path.Data})
		assert.False(t, ids[c.MqlID()], "duplicate id %s", c.MqlID())
		ids[c.MqlID()] = true
	}
	require.Len(t, got, cloudCredentialFixtureEntries)
	assert.Equal(t, row{"aws-shared", "default", "AKIAIOSFODNN7EXAMPLE", "", "/home/alice/.aws/credentials"}, got[0])
	assert.Equal(t, row{"aws-shared", "deploy", "", "", "/home/alice/.aws/config"}, got[4])
	assert.Equal(t, row{"aws-sso-cache", "", "", "https://corp.awsapps.com/start", "/home/alice/.aws/sso/cache/0123456789abcdef.json"}, got[9])
	assert.Equal(t, "gcloud-adc", got[10].kind)
	assert.Equal(t, row{"azure-cli", "", "", "", "/home/alice/.azure/azureProfile.json"}, got[11])
	assert.Equal(t, "/home/alice/.azure/msal_token_cache.json", got[14].file)
	assert.Equal(t, "/home/alice/.azure/service_principal_entries.json", got[15].file)
	assert.Equal(t, row{"kubeconfig", "eks-prod", "", "https://ABCDEF0123456789.gr7.us-west-2.eks.amazonaws.com", "/home/alice/.kube/config"}, got[16])
	assert.Equal(t, row{"kubeconfig", "unused", "", "", "/home/alice/.kube/config"}, got[20])
	assert.Equal(t, "docker-config", got[27].kind)

	// what a file does not state is null, never an empty string
	def := list[0]
	assert.False(t, def.Name.IsNull())
	for field, null := range map[string]bool{
		"principal": def.Principal.IsNull(), "account": def.Account.IsNull(), "tenant": def.Tenant.IsNull(),
		"roleArn": def.RoleArn.IsNull(), "server": def.Server.IsNull(), "expiresAt": def.ExpiresAt.IsNull(),
	} {
		assert.True(t, null, field)
	}
	assert.True(t, list[4].KeyId.IsNull())
	assert.True(t, list[9].Name.IsNull())
	assert.True(t, def.HasSecret.Data)

	// the SSO profile's account, and the Azure entry's shape
	assert.Equal(t, "210987654321", list[7].Account.Data)
	az := list[11]
	assert.Equal(t, "alice@example.com", az.Principal.Data)
	assert.Equal(t, "11111111-1111-1111-1111-111111111111", az.Account.Data)
	assert.Equal(t, "22222222-2222-2222-2222-222222222222", az.Tenant.Data)
	assert.True(t, az.HasSecret.Data)
	assert.True(t, az.Name.IsNull())

	// with a refresh token the SSO entry ends with the client registration
	sso := list[9]
	require.NotNil(t, sso.ExpiresAt.Data)
	assert.Equal(t, "2027-03-08T21:00:00Z", sso.ExpiresAt.Data.Format("2006-01-02T15:04:05Z07:00"))
}

// Synthetic: no field, as the provider sends it over the wire, no ID and no
// error carries a secret, for every fixture at the path its tool writes,
// and for a secret in each position that is read as an identifier.
func TestUserCloudCredentialsNeverCarrySecrets(t *testing.T) {
	identifiers := map[string]string{
		awsCredentialsFile:         "[a]\nrole_arn = @secret@\nsso_account_id = @secret@\nsso_start_url = https://u:@secret@@a.awsapps.com/start?t=@secret@\naws_access_key_id = @secret@\n",
		awsConfigFile:              "[sso-session s]\nsso_start_url = https://@secret@@b.awsapps.com/start\n[profile b]\nsso_session = s\n",
		awsSSOCacheDir + "/a.json": `{"startUrl": "https://u:@secret@@x.awsapps.com/start#@secret@", @json:accessToken@}`,
		gcloudADCFile:              `{"type": "service_account", "client_email": "@secret@", @json:private_key@}`,
		azureProfileFile:           `{"subscriptions": [{"id": "@secret@", "tenantId": "@secret@", "user": {"name": "alice@example.com", "type": "user"}}]}`,
		azureServicePrincipals:     `[{"client_id": "c", "tenant": "@secret@", @json:client_secret@}]`,
		kubeconfigFile:             "clusters:\n- name: k\n  cluster: {server: 'https://admin:@secret@@k.example.com'}\ncontexts:\n- name: c\n  context: {cluster: k, user: u}\nusers:\n- name: u\n  user:\n    exec: {command: aws, args: [--role-arn, @secret@, --token, @secret@], env: [{name: API_TOKEN, value: @secret@}]}\n",
		dockerConfigFile:           `{"auths": {"https://u:@secret@@r.io/v1/": {@json:auth@}}, "credHelpers": {"h.io": "@secret@"}}`,
	}

	variants := map[string]map[string]string{
		"base":            {},
		"authorized user": {gcloudADCFile: "gcloud/authorized_user.json"},
		"impersonated":    {gcloudADCFile: "gcloud/impersonated.json"},
		"external":        {gcloudADCFile: "gcloud/external_account.json"},
		"legacy sso":      {awsSSOCacheDir + "/legacy.json": "aws/sso/cache/legacy.json"},
		"identifiers":     nil,
	}
	entries := 0
	for name, files := range variants {
		fs := cloudCredentialHome(t)
		for dst, src := range files {
			writeCloudCredentialFixture(t, fs, src, "/home/alice/"+dst)
		}
		if name == "identifiers" {
			fs = afero.NewMemMapFs()
			for dst, tmpl := range identifiers {
				content := cloudCredentialFixture([]byte(tmpl))
				require.Contains(t, string(content), cloudCredentialSentinel)
				writeMemFSFile(t, fs, "/home/alice/"+dst, content)
			}
		}
		for _, c := range cloudCredentialList(t, fs, "/home/alice") {
			entries++
			assert.NotContains(t, c.MqlID(), cloudCredentialSentinel)
			for _, field := range cloudCredentialFields {
				res := GetData(c, field, nil)
				require.Empty(t, res.Error, "%s %s", c.MqlID(), field)
				b, err := proto.Marshal(res)
				require.NoError(t, err)
				assert.False(t, bytes.Contains(b, []byte(cloudCredentialSentinel)), "%s: %s.%s carries a secret", name, c.MqlID(), field)
			}
		}
	}
	// 5 variants of the fixture home, one of them with a second SSO file,
	// and the 9 entries of the identifier files
	assert.Equal(t, 5*cloudCredentialFixtureEntries+1+9, entries)

	// a file that does not parse, around a secret: every field but kind and
	// file is an error, and no error quotes the file
	fs := cloudCredentialHome(t)
	writeMemFSFile(t, fs, "/home/alice/"+awsSSOCacheDir+"/broken.json", []byte(`{"accessToken": `+cloudCredentialSentinel+`9`))
	errs := 0
	for _, c := range cloudCredentialList(t, fs, "/home/alice") {
		for _, field := range cloudCredentialFields {
			res := GetData(c, field, nil)
			b, err := proto.Marshal(res)
			require.NoError(t, err)
			assert.False(t, bytes.Contains(b, []byte(cloudCredentialSentinel)), "%s.%s carries a secret", c.MqlID(), field)
			if res.Error != "" {
				errs++
			}
		}
	}
	assert.Equal(t, len(cloudCredentialFields)-2, errs)
}

// Synthetic: refusals fail the list, absence is an empty list.
func TestUserCloudCredentialsRefusals(t *testing.T) {
	t.Run("no files", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		require.NoError(t, mem.MkdirAll("/home/alice", 0o755))
		list, err := cloudCredentialUser(t, mem, "/home/alice").cloudCredentials()
		require.NoError(t, err)
		assert.NotNil(t, list)
		assert.Empty(t, list)
	})

	// no home directory, and homes that do not exist
	for _, home := range []string{"", "/nonexistent", "/dev/null"} {
		list, err := cloudCredentialUser(t, cloudCredentialHome(t), home).cloudCredentials()
		require.NoError(t, err, home)
		assert.NotNil(t, list, home)
		assert.Empty(t, list, home)
	}

	t.Run("home unreadable", func(t *testing.T) {
		fs := &denyFs{Fs: cloudCredentialHome(t), deny: "/home/alice"}
		_, err := cloudCredentialUser(t, fs, "/home/alice").cloudCredentials()
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	})

	t.Run("credentials file unreadable", func(t *testing.T) {
		fs := &denyFs{Fs: cloudCredentialHome(t), deny: "/home/alice/.aws/credentials"}
		list, err := cloudCredentialUser(t, fs, "/home/alice").cloudCredentials()
		require.Error(t, err)
		assert.Nil(t, list)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
		assert.Contains(t, err.Error(), "/home/alice/.aws/credentials")
	})

	for _, deny := range []string{awsSSOCacheDir, gcloudConfigDir + "/" + gcloudLegacyDir, azureServicePrincipals} {
		t.Run(deny+" unreadable", func(t *testing.T) {
			mem := cloudCredentialHome(t)
			require.NoError(t, mem.MkdirAll("/home/alice/"+gcloudConfigDir+"/"+gcloudLegacyDir, 0o755))
			fs := &denyFs{Fs: mem, deny: "/home/alice/" + deny}
			_, err := cloudCredentialUser(t, fs, "/home/alice").cloudCredentials()
			require.Error(t, err)
			assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
		})
	}
}

// Synthetic: `/` is a home directory like any other: it is the home of
// root on AIX and of the user of many containers.
func TestUserCloudCredentialsRootHome(t *testing.T) {
	list := cloudCredentialList(t, cloudCredentialHomeAt(t, ""), "/")
	require.Len(t, list, cloudCredentialFixtureEntries)
	assert.Equal(t, "/.aws/credentials", list[0].File.Data.Path.Data)
	assert.True(t, list[0].HasSecret.Data)
}

// Synthetic: a 2 MiB docker config is one malformed entry; the other
// files are still listed.
func TestUserCloudCredentialsOversizeFile(t *testing.T) {
	fs := cloudCredentialHome(t)
	big := append([]byte(`{"pad": "`), bytes.Repeat([]byte("a"), 2<<20)...)
	big = append(big, []byte(`"}`)...)
	writeMemFSFile(t, fs, "/home/alice/"+dockerConfigFile, big)

	list := cloudCredentialList(t, fs, "/home/alice")
	require.Len(t, list, cloudCredentialFixtureEntries-7+1)

	last := list[len(list)-1]
	assert.Equal(t, "docker-config", last.Kind.Data)
	assert.Equal(t, "/home/alice/.docker/config.json", last.File.Data.Path.Data)
	for _, v := range []error{last.Name.Error, last.Server.Error, last.KeyId.Error, last.Principal.Error, last.Account.Error, last.Tenant.Error, last.RoleArn.Error, last.HasSecret.Error, last.ExpiresAt.Error} {
		require.Error(t, v)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(v))
	}
	assert.Equal(t, "aws-shared", list[0].Kind.Data)
}

// Synthetic: the Azure CLI encrypts its token cache and its service
// principal store on Windows. Neither is opened. The entries they would
// decide have a forbidden error for hasSecret and keep their identifiers;
// the entries another file decides are unaffected.
func TestUserCloudCredentialsEncryptedAzureFiles(t *testing.T) {
	t.Run("token cache", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		writeCloudCredentialFixture(t, mem, "azure/azureProfile.json", "/home/alice/"+azureProfileFile)
		writeCloudCredentialFixture(t, mem, "azure/service_principal_entries.json", "/home/alice/"+azureServicePrincipals)
		writeMemFSFile(t, mem, "/home/alice/"+azureMSALEncrypted, []byte("\x01\x00\x00\x00"+cloudCredentialSentinel+"9"))

		list := cloudCredentialList(t, mem, "/home/alice")
		// 3 subscriptions and the service principal without one
		require.Len(t, list, 4)
		for _, c := range list[:2] {
			assert.Equal(t, "alice@example.com", c.Principal.Data)
			require.Error(t, c.HasSecret.Error)
			assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(c.HasSecret.Error))
			assert.Contains(t, c.HasSecret.Error.Error(), azureMSALEncrypted)
			assert.NotContains(t, c.HasSecret.Error.Error(), cloudCredentialSentinel)
		}
		require.NoError(t, list[2].HasSecret.Error)
		assert.True(t, list[2].HasSecret.Data)
	})

	t.Run("service principal store", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		writeCloudCredentialFixture(t, mem, "azure/azureProfile.json", "/home/alice/"+azureProfileFile)
		writeCloudCredentialFixture(t, mem, "azure/msal_token_cache.json", "/home/alice/"+azureMSALCacheFile)
		writeMemFSFile(t, mem, "/home/alice/"+azureServicePrincipalsE, []byte("\x01"))

		list := cloudCredentialList(t, mem, "/home/alice")
		// 3 subscriptions and the cached account without one
		require.Len(t, list, 4)
		require.NoError(t, list[0].HasSecret.Error)
		assert.True(t, list[0].HasSecret.Data)
		require.Error(t, list[2].HasSecret.Error)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(list[2].HasSecret.Error))
	})

	// with no entry that depends on it, the encrypted file is an entry
	t.Run("alone", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/home/alice/"+azureMSALEncrypted, []byte("\x01"))
		list := cloudCredentialList(t, mem, "/home/alice")
		require.Len(t, list, 1)
		c := list[0]
		assert.Equal(t, "azure-cli", c.Kind.Data)
		assert.Equal(t, "/home/alice/"+azureMSALEncrypted, c.File.Data.Path.Data)
		assert.True(t, c.Principal.IsNull())
		assert.True(t, c.Tenant.IsNull())
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(c.HasSecret.Error))
	})

	// the plaintext file wins when both exist
	t.Run("plaintext beside it", func(t *testing.T) {
		mem := cloudCredentialHome(t)
		writeMemFSFile(t, mem, "/home/alice/"+azureMSALEncrypted, []byte("\x01"))
		list := cloudCredentialList(t, mem, "/home/alice")
		require.Len(t, list, cloudCredentialFixtureEntries)
		require.NoError(t, list[11].HasSecret.Error)
	})
}

// Synthetic: a token cache that does not parse is a malformed entry, and
// hasSecret of the subscriptions it would decide is that error.
func TestUserCloudCredentialsMalformedAzureCache(t *testing.T) {
	mem := afero.NewMemMapFs()
	writeCloudCredentialFixture(t, mem, "azure/azureProfile.json", "/home/alice/"+azureProfileFile)
	writeMemFSFile(t, mem, "/home/alice/"+azureMSALCacheFile, []byte(`{"Account": [`))

	list := cloudCredentialList(t, mem, "/home/alice")
	require.Len(t, list, 4)
	assert.Equal(t, "/home/alice/"+azureMSALCacheFile, list[0].File.Data.Path.Data)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(list[0].Principal.Error))
	// a user's subscription
	assert.Equal(t, "alice@example.com", list[1].Principal.Data)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(list[1].HasSecret.Error))
	// the service principal's subscription: no store, no secret
	require.NoError(t, list[3].HasSecret.Error)
	assert.False(t, list[3].HasSecret.Data)
}

// Synthetic: the application default credentials gcloud keeps per signed-in
// account, named by the account's directory, and gcloud's directory on
// Windows.
func TestUserCloudCredentialsGcloudPaths(t *testing.T) {
	mem := afero.NewMemMapFs()
	legacy := "/" + gcloudLegacyDir + "/alice@example.com/" + gcloudLegacyADCName
	writeCloudCredentialFixture(t, mem, "gcloud/authorized_user.json", "/home/alice/"+gcloudConfigDir+legacy)
	writeCloudCredentialFixture(t, mem, "gcloud/service_account.json", "/home/alice/"+gcloudConfigDirWindows+"/"+gcloudADCName)
	writeCloudCredentialFixture(t, mem, "gcloud/authorized_user.json", "/home/alice/"+gcloudConfigDirWindows+legacy)
	// a directory without the file is no entry
	require.NoError(t, mem.MkdirAll("/home/alice/"+gcloudConfigDir+"/"+gcloudLegacyDir+"/empty", 0o755))

	list := cloudCredentialList(t, mem, "/home/alice")
	require.Len(t, list, 1)
	assert.Equal(t, "gcloud-adc", list[0].Kind.Data)
	assert.Equal(t, "alice@example.com", list[0].Name.Data)
	assert.Equal(t, "example-project", list[0].Account.Data)
	assert.True(t, list[0].HasSecret.Data)
	assert.Equal(t, "/home/alice/"+gcloudConfigDir+legacy, list[0].File.Data.Path.Data)

	windows := &inventory.Platform{Name: "windows", Family: []string{"windows", "os"}}
	raw, err := cloudCredentialUserOn(t, mem, "/home/alice", windows).cloudCredentials()
	require.NoError(t, err)
	require.Len(t, raw, 2)
	adc := raw[0].(*mqlUserCloudCredential)
	assert.Equal(t, "/home/alice/"+gcloudConfigDirWindows+"/"+gcloudADCName, adc.File.Data.Path.Data)
	assert.Equal(t, "scanner@example-project.iam.gserviceaccount.com", adc.Principal.Data)
	assert.True(t, adc.Name.IsNull())
	assert.Equal(t, "alice@example.com", raw[1].(*mqlUserCloudCredential).Name.Data)
}
