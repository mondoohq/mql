// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package javasecurity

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

// Measured: eclipse-temurin:21-jre image, 2026-12-09. Excerpt of
// /opt/java/openjdk/conf/security/java.security, verbatim.
const temurin21 = `security.provider.1=SUN
security.provider.2=SunRsaSign
security.provider.3=SunEC
security.provider.4=SunJSSE
security.provider.5=SunJCE
security.provider.6=SunJGSS
security.provider.7=SunSASL
security.provider.8=XMLDSig
security.provider.9=SunPCSC
security.provider.10=JdkLDAP
security.provider.11=JdkSASL
security.provider.12=SunPKCS11

security.overridePropertiesFile=true

jdk.certpath.disabledAlgorithms=MD2, MD5, SHA1 jdkCA & usage TLSServer, \
    RSA keySize < 1024, DSA keySize < 1024, EC keySize < 224, \
    SHA1 usage SignedJAR & denyAfter 2019-01-01

#   jdk.tls.disabledAlgorithms=MD5, SSLv3, DSA, RSA keySize < 2048, \
#       rsa_pkcs1_sha1, secp224r1, TLS_RSA_*
jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, DTLSv1.0, RC4, DES, \
    MD5withRSA, DH keySize < 1024, EC keySize < 224, 3DES_EDE_CBC, anon, NULL, \
    ECDH, TLS_RSA_*, rsa_pkcs1_sha1 usage HandshakeSignature, \
    ecdsa_sha1 usage HandshakeSignature, dsa_sha1 usage HandshakeSignature

jdk.tls.legacyAlgorithms=NULL, anon, RC4, DES, 3DES_EDE_CBC
`

func TestLoadTemurin(t *testing.T) {
	p := "/opt/java/openjdk/conf/security/java.security"
	fsys := memFS(t, map[string]string{p: temurin21})
	cfg, err := Load(fsys, p, JavaHome(p))
	require.NoError(t, err)
	assert.Equal(t, []string{p}, cfg.Files)

	assert.Equal(t, []string{
		"SSLv3", "TLSv1", "TLSv1.1", "DTLSv1.0", "RC4", "DES",
		"MD5withRSA", "DH keySize < 1024", "EC keySize < 224", "3DES_EDE_CBC", "anon", "NULL",
		"ECDH", "TLS_RSA_*", "rsa_pkcs1_sha1 usage HandshakeSignature",
		"ecdsa_sha1 usage HandshakeSignature", "dsa_sha1 usage HandshakeSignature",
	}, SplitAlgorithms(cfg.Properties["jdk.tls.disabledAlgorithms"]))
	assert.Equal(t, []string{
		"MD2", "MD5", "SHA1 jdkCA & usage TLSServer",
		"RSA keySize < 1024", "DSA keySize < 1024", "EC keySize < 224",
		"SHA1 usage SignedJAR & denyAfter 2019-01-01",
	}, SplitAlgorithms(cfg.Properties["jdk.certpath.disabledAlgorithms"]))

	// security.provider.10 sorts after 9, not after 1.
	assert.Equal(t, []string{
		"SUN", "SunRsaSign", "SunEC", "SunJSSE", "SunJCE", "SunJGSS", "SunSASL",
		"XMLDSig", "SunPCSC", "JdkLDAP", "JdkSASL", "SunPKCS11",
	}, Providers(cfg.Properties))
}

// Measured: fedora:43 image with java-21-openjdk-headless and
// crypto-policies DEFAULT, 2026-12-09. The JDK's java.security sets
// security.useSystemPropertiesFile=true, so the crypto-policies back end
// replaces jdk.tls.disabledAlgorithms with its own list, which also disables
// TLSv1.1 and RSA keys under 2048 bits.
func TestLoadRedHatSystemPropertiesFile(t *testing.T) {
	p := "/usr/lib/jvm/java-21-openjdk/conf/security/java.security"
	fsys := memFS(t, map[string]string{
		p: `security.overridePropertiesFile=true
security.useSystemPropertiesFile=true
jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, DTLSv1.0, RC4, DES, \
    MD5withRSA, DH keySize < 1024, EC keySize < 224, 3DES_EDE_CBC, anon, NULL, \
    ECDH, TLS_RSA_*, rsa_pkcs1_sha1 usage HandshakeSignature, \
    ecdsa_sha1 usage HandshakeSignature, dsa_sha1 usage HandshakeSignature
jdk.tls.legacyAlgorithms=NULL, anon, RC4, DES, 3DES_EDE_CBC
`,
		SystemPropertiesFile: `jdk.tls.disabledAlgorithms=MD2, MD5withDSA, MD5withECDSARIPEMD160withRSA, RIPEMD160withECDSA, RIPEMD160withRSAandMGF1, MD5withRSA, SHA1withRSA, SHA1withDSA, SHA1withECDSA, SHA224withDSA, SHA256withDSA, SHA384withDSA, SHA512withDSA, SHA1withRSAandMGF1, RSA keySize < 2048, DSA keySize < 2048, DH keySize < 2048, EC keySize < 256, include jdk.disabled.namedCurves, TLSv1.1, TLSv1, SSLv3, SSLv2, DTLSv1.0, DHE_DSS, RSA_EXPORT, DHE_DSS_EXPORT, DHE_RSA_EXPORT, DH_DSS_EXPORT, DH_RSA_EXPORT, DH_anon, ECDH_anon, DH_RSA, DH_DSS, ECDH, 3DES_EDE_CBC, DES_CBC, RC4_40, RC4_128, DES40_CBC, RC2, anon, NULL, HmacMD5
jdk.tls.legacyAlgorithms=
`,
	})
	cfg, err := Load(fsys, p, JavaHome(p))
	require.NoError(t, err)
	assert.Equal(t, []string{p, SystemPropertiesFile}, cfg.Files)

	tls := SplitAlgorithms(cfg.Properties["jdk.tls.disabledAlgorithms"])
	assert.Contains(t, tls, "RSA keySize < 2048")
	assert.Contains(t, tls, "include jdk.disabled.namedCurves")
	assert.Equal(t, "MD2", tls[0])
	assert.Equal(t, []string{}, SplitAlgorithms(cfg.Properties["jdk.tls.legacyAlgorithms"]))
}

// Synthetic: the system properties file is applied only when the JDK asks
// for it, as Temurin and Debian's OpenJDK do not.
func TestLoadIgnoresSystemPropertiesFileUnlessEnabled(t *testing.T) {
	p := "/opt/java/openjdk/conf/security/java.security"
	fsys := memFS(t, map[string]string{
		p:                    "security.useSystemPropertiesFile=false\njdk.tls.disabledAlgorithms=SSLv3\n",
		SystemPropertiesFile: "jdk.tls.disabledAlgorithms=TLSv1.1\n",
	})
	cfg, err := Load(fsys, p, JavaHome(p))
	require.NoError(t, err)
	assert.Equal(t, "SSLv3", cfg.Properties["jdk.tls.disabledAlgorithms"])
	assert.Equal(t, []string{p}, cfg.Files)
}

// Measured: eclipse-temurin:25 image, 2026-12-09. These files, appended to
// its java.security, read through java.security.Security.getProperty as
// asserted here; `include` itself is a reserved name there.
func TestLoadInclude(t *testing.T) {
	home := "/opt/java/openjdk"
	p := home + "/conf/security/java.security"
	fsys := memFS(t, map[string]string{
		p: `jdk.tls.disabledAlgorithms=SSLv3
jdk.tls.legacyAlgorithms=NULL
include ${java.home}/conf/security/extra.security
jdk.tls.legacyAlgorithms=RC4
include relative.security
`,
		home + "/conf/security/extra.security":    "jdk.tls.disabledAlgorithms=SSLv3, TLSv1.2\njdk.tls.legacyAlgorithms=DES\n",
		home + "/conf/security/relative.security": "jdk.jar.disabledAlgorithms=MD5\n",
	})
	cfg, err := Load(fsys, p, JavaHome(p))
	require.NoError(t, err)
	assert.Equal(t, "SSLv3, TLSv1.2", cfg.Properties["jdk.tls.disabledAlgorithms"])
	assert.Equal(t, "RC4", cfg.Properties["jdk.tls.legacyAlgorithms"])
	assert.Equal(t, "MD5", cfg.Properties["jdk.jar.disabledAlgorithms"])
	assert.NotContains(t, cfg.Properties, "include")
	assert.Equal(t, []string{p, home + "/conf/security/extra.security", home + "/conf/security/relative.security"}, cfg.Files)
}

// Synthetic: an include loop; no target showed this.
func TestLoadIncludeLoop(t *testing.T) {
	p := "/j/conf/security/java.security"
	fsys := memFS(t, map[string]string{
		p:                             "include a.security\nx=1\n",
		"/j/conf/security/a.security": "include java.security\ny=2\n",
	})
	cfg, err := Load(fsys, p, JavaHome(p))
	require.NoError(t, err)
	assert.Equal(t, "1", cfg.Properties["x"])
	assert.Equal(t, "2", cfg.Properties["y"])
	assert.Len(t, cfg.Files, 2)
}

func TestLoadMissing(t *testing.T) {
	_, err := Load(afero.NewMemMapFs(), "/nope/conf/security/java.security", "/nope")
	assert.ErrorIs(t, err, fs.ErrNotExist)
}

func TestJavaHome(t *testing.T) {
	assert.Equal(t, "/usr/lib/jvm/java-21-openjdk", JavaHome("/usr/lib/jvm/java-21-openjdk/conf/security/java.security"))
	// Java 8 JDK: java.home is its jre directory.
	assert.Equal(t, "/usr/lib/jvm/java-8/jre", JavaHome("/usr/lib/jvm/java-8/jre/lib/security/java.security"))
	assert.Equal(t, `C:\Program Files\Java\jdk-21`, JavaHome(`C:\Program Files\Java\jdk-21\conf\security\java.security`))
}

// Synthetic: a Windows runtime's include resolves with backslashes.
func TestLoadIncludeWindows(t *testing.T) {
	p := `C:\Program Files\Java\jdk-25\conf\security\java.security`
	fsys := memFS(t, map[string]string{
		p: "include extra.security\n",
		`C:\Program Files\Java\jdk-25\conf\security\extra.security`: "jdk.tls.disabledAlgorithms=TLSv1.2\n",
	})
	cfg, err := Load(fsys, p, JavaHome(p))
	require.NoError(t, err)
	assert.Equal(t, "TLSv1.2", cfg.Properties["jdk.tls.disabledAlgorithms"])
}
