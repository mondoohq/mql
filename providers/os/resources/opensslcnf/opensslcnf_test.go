// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package opensslcnf

import (
	"io/fs"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func memFS(t *testing.T, files map[string]string) afero.Fs {
	t.Helper()
	fsys := afero.NewMemMapFs()
	for p, content := range files {
		require.NoError(t, afero.WriteFile(fsys, p, []byte(content), 0o644))
	}
	return fsys
}

// Measured: fedora:43 image, openssl 3.5 and crypto-policies DEFAULT,
// 2026-12-09. /etc/pki/tls/openssl.cnf (comments and the CA sections left
// out) and the opensslcnf.config back end it includes, verbatim.
const fedoraOpensslCnf = `HOME			= .
openssl_conf = openssl_init
config_diagnostics = 0
oid_section = new_oids
[ new_oids ]
tsa_policy1 = 1.2.3.4.1
[openssl_init]
providers = provider_sect
# Load default TLS policy configuration
ssl_conf = ssl_module
alg_section = evp_properties
[ evp_properties ]
#This section is intentionally added empty here
[provider_sect]
default = default_sect
[default_sect]
activate = 1
#Place the third party provider configuration files into this folder
.include /etc/pki/tls/openssl.d

[ ssl_module ]

system_default = crypto_policy

[ crypto_policy ]

.include = /etc/crypto-policies/back-ends/opensslcnf.config

[ ca ]
default_ca	= CA_default		# The default ca section
`

const fedoraOpensslcnfConfig = `CipherString = @SECLEVEL=2:kEECDH:kRSA:kEDH:kPSK:kDHEPSK:kECDHEPSK:kRSAPSK:-aDSS:-3DES:!DES:!RC4:!RC2:!IDEA:-SEED:!eNULL:!aNULL:!MD5:-SHA384:-CAMELLIA:-ARIA:-AESCCM8
Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_128_CCM_SHA256
TLS.MinProtocol = TLSv1.2
TLS.MaxProtocol = TLSv1.3
DTLS.MinProtocol = DTLSv1.2
DTLS.MaxProtocol = DTLSv1.2
SignatureAlgorithms = ?mldsa44:?mldsa65:?mldsa87:ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:ed25519:ed448:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:RSA+SHA256:RSA+SHA384:RSA+SHA512:ECDSA+SHA224:RSA+SHA224
Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768:?p256_mlkem768:?SecP384r1MLKEM1024:?p384_mlkem1024/*X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192

[req]
default_bits = 2048

[openssl_init]
alg_section = evp_properties

[evp_properties]
rh-allow-sha1-signatures = no
`

func TestLoadFedora(t *testing.T) {
	fsys := memFS(t, map[string]string{
		"/etc/pki/tls/openssl.cnf":                         fedoraOpensslCnf,
		"/etc/crypto-policies/back-ends/opensslcnf.config": fedoraOpensslcnfConfig,
	})
	require.NoError(t, fsys.MkdirAll("/etc/pki/tls/openssl.d", 0o755))

	cfg, err := Load(fsys, "/etc/pki/tls/openssl.cnf")
	require.NoError(t, err)
	assert.Equal(t, []string{"/etc/pki/tls/openssl.cnf", "/etc/crypto-policies/back-ends/opensslcnf.config"}, cfg.Files)

	sd := cfg.SystemDefault()
	require.NotNil(t, sd)
	assert.Equal(t, "crypto_policy", sd.Name)

	// The included file's lines land in the section the include sits in,
	// and its own [openssl_init] and [evp_properties] add to those sections.
	v, ok := cfg.Section("evp_properties").Get("rh-allow-sha1-signatures")
	assert.True(t, ok)
	assert.Equal(t, "no", v)
	v, _ = cfg.Section("ca").Get("default_ca")
	assert.Equal(t, "CA_default", v)

	minP, _ := Command(sd, "MinProtocol")
	assert.Equal(t, "TLSv1.2", minP)
	maxP, _ := Command(sd, "MaxProtocol")
	assert.Equal(t, "TLSv1.3", maxP)

	groups, ok := Command(sd, "Groups")
	require.True(t, ok)
	assert.Equal(t, []string{
		"X25519MLKEM768", "x25519_mlkem768", "SecP256r1MLKEM768", "p256_mlkem768", "SecP384r1MLKEM1024", "p384_mlkem1024",
		"X25519", "secp256r1", "X448", "secp521r1", "secp384r1", "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192",
	}, SplitGroups(groups))

	sigs, _ := Command(sd, "SignatureAlgorithms")
	assert.Equal(t, []string{"mldsa44", "mldsa65", "mldsa87", "ECDSA+SHA256"}, SplitSignatureAlgorithms(sigs)[:4])

	suites, _ := Command(sd, "Ciphersuites")
	assert.Equal(t, []string{"TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256", "TLS_AES_128_CCM_SHA256"}, SplitList(suites))
}

// Measured: debian:13 and ubuntu:24.04 images, 2026-12-09. The stock
// configuration loads providers but sets no ssl_conf, so no system-wide TLS
// defaults.
func TestLoadDebianHasNoSystemDefault(t *testing.T) {
	fsys := memFS(t, map[string]string{"/etc/ssl/openssl.cnf": `HOME			= .
openssl_conf = openssl_init
config_diagnostics = 1
oid_section = new_oids
[ new_oids ]
tsa_policy1 = 1.2.3.4.1
[openssl_init]
providers = provider_sect
[provider_sect]
default = default_sect
[default_sect]
# activate = 1
`})
	cfg, err := Load(fsys, "/etc/ssl/openssl.cnf")
	require.NoError(t, err)
	assert.Nil(t, cfg.SystemDefault())
	_, ok := Command(cfg.SystemDefault(), "MinProtocol")
	assert.False(t, ok)
}

func TestLoadMissing(t *testing.T) {
	_, err := Load(afero.NewMemMapFs(), "/etc/ssl/openssl.cnf")
	assert.ErrorIs(t, err, fs.ErrNotExist)
}

const sslHeader = "openssl_conf = i\n[i]\nssl_conf = s\n[s]\nsystem_default = d\n[d]\n"

// Measured: OpenSSL 3.5 on debian:13, 2026-12-09. Each configuration was
// loaded by `openssl s_client` (OPENSSL_CONF) against a TLS 1.2-only server;
// the handshake failing or not showed which MinProtocol was applied.
func TestCommandMinProtocol(t *testing.T) {
	cases := []struct {
		conf string
		want string
	}{
		{"TLS.MinProtocol = TLSv1.3", "TLSv1.3"},
		{"tls.minprotocol = TLSv1.3", "TLSv1.3"},
		{"Foo.MinProtocol = TLSv1.3", "TLSv1.3"},
		{"DTLS.MinProtocol = DTLSv1.2\nMinProtocol = TLSv1.3", "TLSv1.3"},
		{"MinProtocol = TLSv1.3\nDTLS.MinProtocol = DTLSv1.2", "TLSv1.3"},
		{"TLS.MinProtocol = TLSv1.3\nMinProtocol = TLSv1.2", "TLSv1.2"},
		{"MinProtocol = TLSv1.2\nTLS.MinProtocol = TLSv1.3", "TLSv1.3"},
		{"MinProtocol = TLSv1.3\nMinProtocol = TLSv1.2", "TLSv1.2"},
		// A name set again moves to the end of the section, so the second
		// MinProtocol is applied after TLS.MinProtocol.
		{"MinProtocol = TLSv1.2\nTLS.MinProtocol = TLSv1.3\nMinProtocol = TLSv1.2", "TLSv1.2"},
		// A section opened again adds to the earlier one.
		{"MinProtocol = TLSv1.2\n[x]\nfoo=1\n[d]\nTLS.MinProtocol = TLSv1.3", "TLSv1.3"},
		{"[ d ] # c\nMinProtocol = TLSv1.3", "TLSv1.3"},
		{`MinProtocol = "TLSv1.3"`, "TLSv1.3"},
		{"MinProtocol = TLSv1.3 # x", "TLSv1.3"},
	}
	for _, tc := range cases {
		t.Run(tc.conf, func(t *testing.T) {
			cfg := Parse(sslHeader + tc.conf + "\n")
			got, ok := Command(cfg.SystemDefault(), "MinProtocol")
			require.True(t, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

// Measured: OpenSSL 3.5 on debian:13, 2026-12-09, as TestCommandMinProtocol.
func TestLoadIncludes(t *testing.T) {
	t.Run("nested include", func(t *testing.T) {
		fsys := memFS(t, map[string]string{
			"/etc/x/o.cnf": sslHeader + ".include /etc/x/a.cnf\n",
			"/etc/x/a.cnf": ".include /etc/x/b.cnf\n",
			"/etc/x/b.cnf": "MinProtocol = TLSv1.3\n",
		})
		cfg, err := Load(fsys, "/etc/x/o.cnf")
		require.NoError(t, err)
		got, _ := Command(cfg.SystemDefault(), "MinProtocol")
		assert.Equal(t, "TLSv1.3", got)
		assert.Equal(t, []string{"/etc/x/o.cnf", "/etc/x/a.cnf", "/etc/x/b.cnf"}, cfg.Files)
	})

	t.Run("relative include follows includedir", func(t *testing.T) {
		fsys := memFS(t, map[string]string{
			"/etc/x/o.cnf": sslHeader + ".pragma includedir:/etc/x\n.include b.cnf\n",
			"/etc/x/b.cnf": "MinProtocol = TLSv1.3\n",
		})
		cfg, err := Load(fsys, "/etc/x/o.cnf")
		require.NoError(t, err)
		got, _ := Command(cfg.SystemDefault(), "MinProtocol")
		assert.Equal(t, "TLSv1.3", got)
	})

	// OpenSSL resolved it against the working directory of s_client: it
	// applied with the program started in /etc/x and not from /.
	t.Run("relative include without includedir is not followed", func(t *testing.T) {
		fsys := memFS(t, map[string]string{
			"/etc/x/o.cnf":   sslHeader + ".include inc.cnf\n",
			"/etc/x/inc.cnf": "MinProtocol = TLSv1.3\n",
		})
		cfg, err := Load(fsys, "/etc/x/o.cnf")
		require.NoError(t, err)
		_, ok := Command(cfg.SystemDefault(), "MinProtocol")
		assert.False(t, ok)
		assert.Equal(t, []string{"/etc/x/o.cnf"}, cfg.Files)
	})

	t.Run("directory includes .cnf and .conf in any case", func(t *testing.T) {
		fsys := memFS(t, map[string]string{
			"/etc/x/o.cnf":    sslHeader + ".include /etc/x/d\n",
			"/etc/x/d/a.txt":  "MinProtocol = TLSv1.1\n",
			"/etc/x/d/b.CNF":  "MinProtocol = TLSv1.2\n",
			"/etc/x/d/c.conf": "MaxProtocol = TLSv1.3\n",
		})
		cfg, err := Load(fsys, "/etc/x/o.cnf")
		require.NoError(t, err)
		got, _ := Command(cfg.SystemDefault(), "MinProtocol")
		assert.Equal(t, "TLSv1.2", got)
		assert.Equal(t, []string{"/etc/x/o.cnf", "/etc/x/d/b.CNF", "/etc/x/d/c.conf"}, cfg.Files)
	})

	t.Run("missing include is skipped", func(t *testing.T) {
		fsys := memFS(t, map[string]string{
			"/etc/x/o.cnf": sslHeader + ".include /etc/x/missing.cnf\nMinProtocol = TLSv1.3\n",
		})
		cfg, err := Load(fsys, "/etc/x/o.cnf")
		require.NoError(t, err)
		got, _ := Command(cfg.SystemDefault(), "MinProtocol")
		assert.Equal(t, "TLSv1.3", got)
	})

	// The include keyword needs its dot: without it, it is a plain name.
	t.Run("include without dot is a value", func(t *testing.T) {
		fsys := memFS(t, map[string]string{
			"/etc/x/o.cnf":   sslHeader + "include = /etc/x/inc.cnf\n",
			"/etc/x/inc.cnf": "MinProtocol = TLSv1.3\n",
		})
		cfg, err := Load(fsys, "/etc/x/o.cnf")
		require.NoError(t, err)
		_, ok := Command(cfg.SystemDefault(), "MinProtocol")
		assert.False(t, ok)
		v, _ := cfg.SystemDefault().Get("include")
		assert.Equal(t, "/etc/x/inc.cnf", v)
	})
}

// Synthetic: a file that includes the directory it sits in; no target
// showed this.
func TestLoadIncludeCycle(t *testing.T) {
	fsys := memFS(t, map[string]string{
		"/etc/x/o.cnf": sslHeader + ".include /etc/x\nMinProtocol = TLSv1.3\n",
	})
	cfg, err := Load(fsys, "/etc/x/o.cnf")
	require.NoError(t, err)
	assert.Equal(t, []string{"/etc/x/o.cnf"}, cfg.Files)
	got, _ := Command(cfg.SystemDefault(), "MinProtocol")
	assert.Equal(t, "TLSv1.3", got)
}

// Synthetic: value syntax from the OpenSSL config(5) manual; no target
// showed these.
func TestParseValues(t *testing.T) {
	cfg := Parse(`a = 'single # quoted'
b = "double \"escaped\"" # comment
c = one\
two
d = $dir/certs
e = x\#y
missing equal sign
`)
	sec := cfg.Section(DefaultSection)
	get := func(name string) string {
		v, ok := sec.Get(name)
		require.True(t, ok, name)
		return v
	}
	assert.Equal(t, "single # quoted", get("a"))
	assert.Equal(t, `double "escaped"`, get("b"))
	assert.Equal(t, "onetwo", get("c"))
	assert.Equal(t, "$dir/certs", get("d"))
	assert.Equal(t, "x#y", get("e"))
	assert.Len(t, sec.Values, 5)
}

func TestCommandCurvesIsGroups(t *testing.T) {
	// Synthetic: Curves is the older name OpenSSL still accepts for Groups.
	cfg := Parse(sslHeader + "Curves = X25519:P-256\n")
	got, ok := Command(cfg.SystemDefault(), "Groups")
	require.True(t, ok)
	assert.Equal(t, "X25519:P-256", got)
}

func TestSplitGroups(t *testing.T) {
	// Synthetic: OpenSSL 3.5 group list syntax with DEFAULT and a removal.
	assert.Equal(t, []string{"DEFAULT", "-ffdhe2048", "X25519MLKEM768"}, SplitGroups("DEFAULT:-ffdhe2048/?*X25519MLKEM768"))
	assert.Equal(t, []string{}, SplitGroups(""))
}
