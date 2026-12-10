// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/vault/connection"
)

// Measured: the CA public keys of ssh-ed/ and ssh-rsa/ on Vault 2.2.2,
// 2026-12-10, generated with key_type ssh-ed25519 and with key_type ssh-rsa
// and key_bits 4096. The fingerprint of the RSA key is the one ssh-keygen -L
// printed as Signing CA of a certificate the engine signed.
func TestNewSSHCA(t *testing.T) {
	ed := newSSHCA("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFEqFze4EAeH6ka2x76OQc484VYXKObsps9pf9g+RDV9", true)
	assert.True(t, ed.parsed)
	assert.Equal(t, "ssh-ed25519", ed.key.Algorithm)
	assert.Equal(t, int64(256), ed.key.Bits)

	rsa := newSSHCA(rsa4096CA, true)
	assert.True(t, rsa.parsed)
	assert.Equal(t, "ssh-rsa", rsa.key.Algorithm)
	assert.Equal(t, int64(4096), rsa.key.Bits)
	assert.Equal(t, "SHA256:kCr2/LXadDQuvkDnO+rwuRElcEGLOy8+a8yojSPBrM8", rsa.key.Fingerprint)
}

// Synthetic: an engine without a CA key, and a key that cannot be read.
func TestNewSSHCAUnset(t *testing.T) {
	none := newSSHCA("", false)
	assert.False(t, none.configured)
	assert.False(t, none.parsed)

	broken := newSSHCA("ssh-rsa notbase64", true)
	assert.True(t, broken.configured)
	assert.False(t, broken.parsed)
}

// Measured: role users of ssh-ed/ and role otp of ssh-rsa/ on Vault 2.2.2,
// 2026-12-10 (connection/testdata/ssh-*.json).
func TestSSHRoleArgs(t *testing.T) {
	ca := sshRoleArgs(&connection.SSHRole{
		KeyType:               "ca",
		AlgorithmSigner:       "default",
		AllowedUserKeyLengths: connection.SSHKeyLengths{"ed25519": {0}, "rsa": {3072, 4096}},
		AllowUserCertificates: true,
		AllowedUsers:          connection.CommaList{"*"},
		AllowedExtensions:     connection.CommaList{"permit-pty", "permit-port-forwarding"},
		DefaultExtensions:     connection.StringValueMap{"permit-pty": ""},
		TTL:                   1800,
		MaxTTL:                3600,
		NotBeforeDuration:     30,
	})
	assert.Equal(t, "default", ca["algorithmSigner"].Value)
	assert.Equal(t, map[string]any{"ed25519": []any{int64(0)}, "rsa": []any{int64(3072), int64(4096)}}, ca["allowedUserKeyLengths"].Value)
	assert.Equal(t, true, ca["allowUserCertificates"].Value)
	assert.Equal(t, false, ca["allowHostCertificates"].Value)
	assert.Equal(t, []any{"*"}, ca["allowedUsers"].Value)
	assert.Equal(t, []any{"permit-pty", "permit-port-forwarding"}, ca["allowedExtensions"].Value)
	assert.Equal(t, map[string]any{"permit-pty": ""}, ca["defaultExtensions"].Value)
	assert.Equal(t, int64(1800), ca["ttlSeconds"].Value)
	assert.Equal(t, int64(3600), ca["maxTtlSeconds"].Value)
	assert.Equal(t, int64(30), ca["notBeforeSeconds"].Value)
	for _, k := range []string{"cidrList", "excludeCidrList", "port"} {
		assert.Equal(t, llx.NilData, ca[k], "%s belongs to otp roles", k)
	}

	otp := sshRoleArgs(&connection.SSHRole{
		KeyType:         "otp",
		DefaultUser:     "ubuntu",
		CIDRList:        connection.CommaList{"10.0.0.0/8"},
		ExcludeCIDRList: connection.CommaList{},
		Port:            22,
	})
	assert.Equal(t, "otp", otp["keyType"].Value)
	assert.Equal(t, "ubuntu", otp["defaultUser"].Value)
	assert.Equal(t, []any{"10.0.0.0/8"}, otp["cidrList"].Value)
	assert.Equal(t, []any{}, otp["excludeCidrList"].Value)
	assert.Equal(t, int64(22), otp["port"].Value)
	for _, k := range []string{"algorithmSigner", "allowedUserKeyLengths", "allowUserCertificates", "ttlSeconds", "defaultExtensions"} {
		assert.Equal(t, llx.NilData, otp[k], "%s belongs to ca roles", k)
	}
}

// Synthetic: a ca role whose answer leaves out the maps and lists has empty
// values, not null ones.
func TestSSHRoleArgsEmptyCA(t *testing.T) {
	ca := sshRoleArgs(&connection.SSHRole{KeyType: "ca"})
	assert.Equal(t, map[string]any{}, ca["allowedUserKeyLengths"].Value)
	assert.Equal(t, map[string]any{}, ca["defaultExtensions"].Value)
	assert.Equal(t, []any{}, ca["allowedDomains"].Value)
}

// Synthetic: the error names the query that lists SSH roles.
func TestInitVaultSshRole(t *testing.T) {
	_, _, err := initVaultSshRole(nil, nil)
	assert.ErrorContains(t, err, "vault.ssh.role cannot be created on its own, use vault.sshEngines { roles }")
}

const rsa4096CA = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQC0T0TjgEHev2gEAHzQl3VTH4FDQEMJjYh3YdN1Njm4cSXDhsRDxWmNz74mQEMdNk7YIHDwaKmt2OOlsRPCdAWKsF/67lZi6qRtu5iUh2ZvrVQ02/aqPqAc0BbTfuLiIv9sD3USyaHh4Z/f6m0PopYq10PJ27GxiHeUFXrCdzDnHX74d15ZBg1fOIAY7MIJvd0oHkz1YmPpCYK/tD93soivdmHwklzfDEbKAmFebR2qwmj7hG8hOZ9sqlDdLGHPen8FY22KRIIAU+seVfHOYZmJB7XOhH7LWXkMPrGyXSTTFYE7ZKOFLRRl0n+bOggYJlehBqTkuPW2QAljTDc6jjs4WfV3OxWIhjow2wjaExflhiQUIzR2F0wgvsuwi1cdLiyqfPB0Ju+OpsoYfAnRv5bQWhyiB9dlY/tfDK1RSivCPJHSEF29pb9+mPW/OovXKUSO0DTfs0aEewimSfouj71xJ122AQ+dVyWNk2/G0/Aaw26BjFrLJjVMBQe7V1dyUuFLFNtdIOx20LrtUBdRzIsRrn5k/bQioUKKwfBzMxkfXh+lgtGgDnM2yUOMXfcjRMsHFU4qxNsTSSsJP50hXgzIPucIikFQIShXdqoDJ3O55JG9gfPnuub1EDTGCJGP5mZIJjnv1vRUDrZvN+BETAGL7Z6zsGatc9hbiYwUl1Hy2Q=="
