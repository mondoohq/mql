// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// All OCIDs, fingerprints and keys below are synthetic. Each source gets
// its own values so an assertion names the source a field came from.
const (
	flagTenancy = "ocid1.tenancy.oc1..flag"
	flagUser    = "ocid1.user.oc1..flag"
	flagFP      = "11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11"
	flagRegion  = "us-ashburn-1"

	envTenancy = "ocid1.tenancy.oc1..env"
	envUser    = "ocid1.user.oc1..env"
	envFP      = "22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22"
	envRegion  = "eu-frankfurt-1"

	fileTenancy = "ocid1.tenancy.oc1..file"
	fileUser    = "ocid1.user.oc1..file"
	fileFP      = "33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33"
	fileRegion  = "ap-tokyo-1"

	otherTenancy = "ocid1.tenancy.oc1..other"
	otherUser    = "ocid1.user.oc1..other"
	otherFP      = "44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44"
	otherRegion  = "uk-london-1"
)

var (
	testKeysOnce sync.Once
	testKeys     [3]*rsa.PrivateKey
)

// keys returns three distinct RSA keys: one per source.
func keys(t *testing.T) (flagKey, envKey, fileKey *rsa.PrivateKey) {
	t.Helper()
	testKeysOnce.Do(func() {
		for i := range testKeys {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				panic(err)
			}
			testKeys[i] = k
		}
	})
	return testKeys[0], testKeys[1], testKeys[2]
}

func keyPEM(k *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
	require.NoError(t, os.WriteFile(p, data, 0o600))
	return p
}

// isolate clears every variable the resolver reads and points HOME at an
// empty directory, so no test sees the developer's own OCI setup.
func isolate(t *testing.T) string {
	t.Helper()
	for _, v := range []string{
		EnvProfile, EnvConfigFile, EnvTenancy, EnvUser, EnvRegion, EnvFingerprint,
		EnvKeyFile, EnvKeyContent, EnvPassphrase, "OCI_REGION",
		"TF_VAR_tenancy_ocid", "TF_VAR_user_ocid", "TF_VAR_fingerprint", "TF_VAR_region", "TF_VAR_private_key_path",
	} {
		t.Setenv(v, "")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	return home
}

// setFullEnv sets every API key variable to the env values.
func setFullEnv(t *testing.T, key *rsa.PrivateKey) {
	t.Setenv(EnvTenancy, envTenancy)
	t.Setenv(EnvUser, envUser)
	t.Setenv(EnvFingerprint, envFP)
	t.Setenv(EnvRegion, envRegion)
	t.Setenv(EnvKeyContent, string(keyPEM(key)))
}

func fullFlags(key *rsa.PrivateKey) *inventory.Config {
	return &inventory.Config{
		Options: map[string]string{
			"tenancy":     flagTenancy,
			"user":        flagUser,
			"fingerprint": flagFP,
			"region":      flagRegion,
		},
		Credentials: []*vault.Credential{{Type: vault.CredentialType_private_key, Secret: keyPEM(key)}},
	}
}

// writeConfig writes an OCI config file with a DEFAULT profile built from
// the file values and an OTHER profile, both using keyPath.
func writeConfig(t *testing.T, path, keyPath string) string {
	t.Helper()
	content := "[DEFAULT]\n" +
		"tenancy=" + fileTenancy + "\nuser=" + fileUser + "\nfingerprint=" + fileFP +
		"\nregion=" + fileRegion + "\nkey_file=" + keyPath + "\n\n" +
		"[OTHER]\n" +
		"tenancy=" + otherTenancy + "\nuser=" + otherUser + "\nfingerprint=" + otherFP +
		"\nregion=" + otherRegion + "\nkey_file=" + keyPath + "\n"
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

type want struct {
	tenancy, user, fingerprint, region string
	key                                *rsa.PrivateKey
}

func assertResolved(t *testing.T, conf *inventory.Config, w want) {
	t.Helper()
	p, err := apiKeyConfig(conf)
	require.NoError(t, err)
	tenancy, _ := p.TenancyOCID()
	user, _ := p.UserOCID()
	fp, _ := p.KeyFingerprint()
	region, _ := p.Region()
	keyID, _ := p.KeyID()
	key, err := p.PrivateRSAKey()
	require.NoError(t, err)

	assert.Equal(t, w.tenancy, tenancy, "tenancy")
	assert.Equal(t, w.user, user, "user")
	assert.Equal(t, w.fingerprint, fp, "fingerprint")
	assert.Equal(t, w.region, region, "region")
	// The request signer uses KeyID, so it must be built from the resolved
	// fields, not from whichever single source had all three.
	assert.Equal(t, w.tenancy+"/"+w.user+"/"+w.fingerprint, keyID, "keyID")
	assert.True(t, w.key.Equal(key), "private key came from the wrong source")
}

// Synthetic: the resolution order of every field across flag, OCI_CLI_*
// environment variable and config file, using the OCI CLI's documented
// precedence. No live target is needed to state these cases.
func TestAPIKeyConfigPrecedence(t *testing.T) {
	flagKey, envKey, fileKey := keys(t)

	t.Run("flags only", func(t *testing.T) {
		isolate(t)
		assertResolved(t, fullFlags(flagKey), want{flagTenancy, flagUser, flagFP, flagRegion, flagKey})
	})

	t.Run("env only", func(t *testing.T) {
		isolate(t)
		setFullEnv(t, envKey)
		assertResolved(t, &inventory.Config{}, want{envTenancy, envUser, envFP, envRegion, envKey})
	})

	t.Run("file only, default location", func(t *testing.T) {
		home := isolate(t)
		keyPath := writeFile(t, home, "file.pem", keyPEM(fileKey))
		writeConfig(t, filepath.Join(home, ".oci", "config"), keyPath)
		assertResolved(t, &inventory.Config{}, want{fileTenancy, fileUser, fileFP, fileRegion, fileKey})
	})

	t.Run("flags beat env", func(t *testing.T) {
		isolate(t)
		setFullEnv(t, envKey)
		assertResolved(t, fullFlags(flagKey), want{flagTenancy, flagUser, flagFP, flagRegion, flagKey})
	})

	t.Run("env beats file", func(t *testing.T) {
		home := isolate(t)
		keyPath := writeFile(t, home, "file.pem", keyPEM(fileKey))
		writeConfig(t, filepath.Join(home, ".oci", "config"), keyPath)
		setFullEnv(t, envKey)
		assertResolved(t, &inventory.Config{}, want{envTenancy, envUser, envFP, envRegion, envKey})
	})

	t.Run("partial flags override only their fields of a file profile", func(t *testing.T) {
		home := isolate(t)
		keyPath := writeFile(t, home, "file.pem", keyPEM(fileKey))
		writeConfig(t, filepath.Join(home, ".oci", "config"), keyPath)
		conf := &inventory.Config{Options: map[string]string{"region": flagRegion, "fingerprint": flagFP}}
		assertResolved(t, conf, want{fileTenancy, fileUser, flagFP, flagRegion, fileKey})
	})

	t.Run("partial env overrides only its fields of a file profile", func(t *testing.T) {
		home := isolate(t)
		keyPath := writeFile(t, home, "file.pem", keyPEM(fileKey))
		writeConfig(t, filepath.Join(home, ".oci", "config"), keyPath)
		t.Setenv(EnvRegion, envRegion)
		t.Setenv(EnvUser, envUser)
		assertResolved(t, &inventory.Config{}, want{fileTenancy, envUser, fileFP, envRegion, fileKey})
	})

	t.Run("flag region over env and file", func(t *testing.T) {
		home := isolate(t)
		keyPath := writeFile(t, home, "file.pem", keyPEM(fileKey))
		writeConfig(t, filepath.Join(home, ".oci", "config"), keyPath)
		t.Setenv(EnvRegion, envRegion)
		conf := &inventory.Config{Options: map[string]string{"region": flagRegion}}
		assertResolved(t, conf, want{fileTenancy, fileUser, fileFP, flagRegion, fileKey})
	})
}

// Synthetic: which private key wins when several sources name one.
func TestAPIKeyConfigPrivateKeySource(t *testing.T) {
	flagKey, envKey, fileKey := keys(t)

	t.Run("key content beats key file in env", func(t *testing.T) {
		home := isolate(t)
		setFullEnv(t, envKey)
		t.Setenv(EnvKeyFile, writeFile(t, home, "other.pem", keyPEM(fileKey)))
		assertResolved(t, &inventory.Config{}, want{envTenancy, envUser, envFP, envRegion, envKey})
	})

	t.Run("env key file beats config key_file", func(t *testing.T) {
		home := isolate(t)
		writeConfig(t, filepath.Join(home, ".oci", "config"), writeFile(t, home, "file.pem", keyPEM(fileKey)))
		t.Setenv(EnvKeyFile, writeFile(t, home, "env.pem", keyPEM(envKey)))
		assertResolved(t, &inventory.Config{}, want{fileTenancy, fileUser, fileFP, fileRegion, envKey})
	})

	t.Run("env key file with ~ expands to HOME", func(t *testing.T) {
		home := isolate(t)
		writeFile(t, home, "keys/env.pem", keyPEM(envKey))
		setFullEnv(t, envKey)
		t.Setenv(EnvKeyContent, "")
		t.Setenv(EnvKeyFile, "~/keys/env.pem")
		assertResolved(t, &inventory.Config{}, want{envTenancy, envUser, envFP, envRegion, envKey})
	})

	t.Run("flag key beats env key content", func(t *testing.T) {
		isolate(t)
		setFullEnv(t, envKey)
		conf := &inventory.Config{Credentials: []*vault.Credential{{Type: vault.CredentialType_private_key, Secret: keyPEM(flagKey)}}}
		assertResolved(t, conf, want{envTenancy, envUser, envFP, envRegion, flagKey})
	})

	t.Run("unparseable env key content is an error that does not echo it", func(t *testing.T) {
		isolate(t)
		setFullEnv(t, envKey)
		t.Setenv(EnvKeyContent, "not-a-pem-secret-value")
		_, err := apiKeyConfig(&inventory.Config{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), EnvKeyContent)
		assert.NotContains(t, err.Error(), "not-a-pem-secret-value")
	})
}

// Synthetic: OCI_CLI_PROFILE and OCI_CLI_CONFIG_FILE choose the config file
// layer, and their flags still win.
func TestAPIKeyConfigProfileAndFileSelection(t *testing.T) {
	_, envKey, fileKey := keys(t)

	t.Run("OCI_CLI_PROFILE selects a profile in the default file", func(t *testing.T) {
		home := isolate(t)
		writeConfig(t, filepath.Join(home, ".oci", "config"), writeFile(t, home, "file.pem", keyPEM(fileKey)))
		t.Setenv(EnvProfile, "OTHER")
		assertResolved(t, &inventory.Config{}, want{otherTenancy, otherUser, otherFP, otherRegion, fileKey})
	})

	t.Run("--profile beats OCI_CLI_PROFILE", func(t *testing.T) {
		home := isolate(t)
		writeConfig(t, filepath.Join(home, ".oci", "config"), writeFile(t, home, "file.pem", keyPEM(fileKey)))
		t.Setenv(EnvProfile, "OTHER")
		conf := &inventory.Config{Options: map[string]string{"profile": "DEFAULT"}}
		assertResolved(t, conf, want{fileTenancy, fileUser, fileFP, fileRegion, fileKey})
	})

	t.Run("OCI_CLI_CONFIG_FILE selects the file", func(t *testing.T) {
		home := isolate(t)
		keyPath := writeFile(t, home, "file.pem", keyPEM(fileKey))
		// The default location holds a profile that must not be read.
		writeFile(t, home, ".oci/config", []byte("[DEFAULT]\ntenancy=ocid1.tenancy.oc1..wrong\n"))
		t.Setenv(EnvConfigFile, writeConfig(t, filepath.Join(home, "env", "config"), keyPath))
		t.Setenv(EnvProfile, "OTHER")
		assertResolved(t, &inventory.Config{}, want{otherTenancy, otherUser, otherFP, otherRegion, fileKey})
	})

	t.Run("--config-file beats OCI_CLI_CONFIG_FILE", func(t *testing.T) {
		home := isolate(t)
		keyPath := writeFile(t, home, "file.pem", keyPEM(fileKey))
		t.Setenv(EnvConfigFile, writeFile(t, home, "env/config", []byte("[DEFAULT]\ntenancy=ocid1.tenancy.oc1..wrong\n")))
		conf := &inventory.Config{Options: map[string]string{"config-file": writeConfig(t, filepath.Join(home, "flag", "config"), keyPath)}}
		assertResolved(t, conf, want{fileTenancy, fileUser, fileFP, fileRegion, fileKey})
	})

	t.Run("missing config file with complete env", func(t *testing.T) {
		isolate(t)
		setFullEnv(t, envKey)
		t.Setenv(EnvConfigFile, "/nonexistent/oci/config")
		assertResolved(t, &inventory.Config{}, want{envTenancy, envUser, envFP, envRegion, envKey})
	})

	t.Run("missing config file with incomplete env names what is missing", func(t *testing.T) {
		isolate(t)
		setFullEnv(t, envKey)
		t.Setenv(EnvFingerprint, "")
		t.Setenv(EnvConfigFile, "/nonexistent/oci/config")
		_, err := apiKeyConfig(&inventory.Config{})
		require.Error(t, err)
		msg := err.Error()
		assert.Contains(t, msg, "fingerprint (--fingerprint, OCI_CLI_FINGERPRINT")
		assert.Contains(t, msg, "/nonexistent/oci/config")
		assert.NotContains(t, msg, "tenancy (")
		assert.NotContains(t, msg, "private key (")
		assert.NotContains(t, msg, "PRIVATE KEY")
	})
}

// Synthetic: the passphrase of an encrypted key, from --key-secret (a
// password credential without a key) or OCI_CLI_PASSPHRASE.
func TestAPIKeyConfigPassphrase(t *testing.T) {
	_, _, fileKey := keys(t)
	//nolint:staticcheck // legacy PEM encryption is what `openssl rsa -des3` writes and what the SDK decrypts
	block, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(fileKey), []byte("s3cret"), x509.PEMCipherAES256)
	require.NoError(t, err)
	encrypted := pem.EncodeToMemory(block)

	setup := func(t *testing.T) {
		home := isolate(t)
		writeConfig(t, filepath.Join(home, ".oci", "config"), writeFile(t, home, "enc.pem", encrypted))
	}

	t.Run("--key-secret decrypts the config file key", func(t *testing.T) {
		setup(t)
		conf := &inventory.Config{Credentials: []*vault.Credential{{Type: vault.CredentialType_password, Password: "s3cret"}}}
		assertResolved(t, conf, want{fileTenancy, fileUser, fileFP, fileRegion, fileKey})
	})

	t.Run("OCI_CLI_PASSPHRASE decrypts the config file key", func(t *testing.T) {
		setup(t)
		t.Setenv(EnvPassphrase, "s3cret")
		assertResolved(t, &inventory.Config{}, want{fileTenancy, fileUser, fileFP, fileRegion, fileKey})
	})

	t.Run("--key-secret beats OCI_CLI_PASSPHRASE", func(t *testing.T) {
		setup(t)
		t.Setenv(EnvPassphrase, "wrong")
		conf := &inventory.Config{Credentials: []*vault.Credential{{Type: vault.CredentialType_password, Password: "s3cret"}}}
		assertResolved(t, conf, want{fileTenancy, fileUser, fileFP, fileRegion, fileKey})
	})

	t.Run("no passphrase fails without echoing secrets", func(t *testing.T) {
		setup(t)
		_, err := apiKeyConfig(&inventory.Config{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "private key (")
		assert.False(t, strings.Contains(err.Error(), "BEGIN"))
	})
}

func TestSettingsFromConfigRejectsOtherCredentials(t *testing.T) {
	_, err := settingsFromConfig(&inventory.Config{Credentials: []*vault.Credential{{Type: vault.CredentialType_bearer}}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bearer")
}

func TestHasPrivateKeyCredential(t *testing.T) {
	assert.False(t, hasPrivateKeyCredential(&inventory.Config{}))
	assert.False(t, hasPrivateKeyCredential(&inventory.Config{Credentials: []*vault.Credential{{Type: vault.CredentialType_password}}}))
	assert.True(t, hasPrivateKeyCredential(&inventory.Config{Credentials: []*vault.Credential{{Type: vault.CredentialType_private_key}}}))
}
