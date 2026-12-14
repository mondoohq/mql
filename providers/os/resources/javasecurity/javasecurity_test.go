// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package javasecurity

import (
	archivetar "archive/tar"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pkg/sftp"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/connection/tar"
)

// memFS holds the files, all owned by root, as a Linux system ships them.
func memFS(t *testing.T, files map[string]string) afero.Fs {
	t.Helper()
	return filesOwnedBy(t, 0, files)
}

// filesOwnedBy holds the files with owner uid, or with no owner for -1, as a
// Windows file system reports them.
func filesOwnedBy(t *testing.T, uid int64, files map[string]string) afero.Fs {
	t.Helper()
	m := map[string]statMeta{}
	for p, content := range files {
		m[p] = statMeta{uid: uid, mode: 0o644, body: content}
	}
	return newOwnerFS(t, m)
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

// Synthetic: a Windows file system reports no owner, so an include is not
// followed, even next to the java.security file.
func TestLoadIncludeWindows(t *testing.T) {
	p := `C:\Program Files\Java\jdk-25\conf\security\java.security`
	fsys := filesOwnedBy(t, -1, map[string]string{
		p: "include extra.security\nx=1\n",
		`C:\Program Files\Java\jdk-25\conf\security\extra.security`: "jdk.tls.disabledAlgorithms=TLSv1.2\n",
	})
	cfg, err := Load(fsys, p, JavaHome(p))
	require.NoError(t, err)
	assert.Equal(t, []string{p}, cfg.Files)
	assert.Equal(t, map[string]string{"x": "1"}, cfg.Properties)
}

// ownerFS reports an owner (uid -1 for none) and mode for each file, on the
// path and on an open handle, as a local or SSH connection's stat does. The
// contents come from the embedded MemMapFs.
type ownerFS struct {
	afero.Fs
	meta map[string]statMeta
	// sftp reports the owner the way an SSH connection without sudo does,
	// in an *sftp.FileStat.
	sftp bool
	// handleUID, when set, is the uid an open handle reports instead of the
	// file's: -1 for none, as a running container's handle reports it before
	// its content is read.
	handleUID *int64
	// readUID is the uid a handle reports once its content is read, as a
	// running container's names the owner of the copied content. A path
	// missing here keeps handleUID.
	readUID map[string]int64
	// links are paths that are symlinks to their file: their stat keeps
	// fs.ModeSymlink beside the target's mode, as stat run on the asset
	// reports it.
	links map[string]bool
}

type statMeta struct {
	uid  int64
	mode os.FileMode
	body string
}

func (o ownerFS) info(p string, fi os.FileInfo) os.FileInfo {
	m, ok := o.meta[p]
	if !ok {
		return fi
	}
	mode := m.mode
	if o.links[p] {
		mode |= fs.ModeSymlink
	}
	info := shared.FileInfo{FName: fi.Name(), FSize: fi.Size(), FMode: mode, Uid: m.uid}
	if m.uid < 0 {
		return noOwner{&info}
	}
	if o.sftp {
		return sftpInfo{&info, &sftp.FileStat{UID: uint32(m.uid), Mode: uint32(m.mode.Perm())}}
	}
	return &info
}

// sftpInfo is a FileInfo whose Sys is an SFTP stat.
type sftpInfo struct {
	*shared.FileInfo
	stat *sftp.FileStat
}

func (s sftpInfo) Sys() any { return s.stat }

// noOwner is a FileInfo whose Sys reports no owner.
type noOwner struct{ *shared.FileInfo }

func (noOwner) Sys() any { return nil }

func (o *ownFile) Stat() (os.FileInfo, error) {
	fi, err := o.File.Stat()
	if err != nil {
		return nil, err
	}
	if uid := o.fs.handleUID; uid != nil {
		m := o.fs.meta[o.path]
		u := *uid
		if r, ok := o.fs.readUID[o.path]; ok && o.read {
			u = r
		}
		return &shared.FileInfo{FName: fi.Name(), FSize: fi.Size(), FMode: m.mode, Uid: u, Gid: -1}, nil
	}
	return o.fs.info(o.path, fi), nil
}

func (o *ownFile) Read(b []byte) (int, error) {
	o.read = true
	return o.File.Read(b)
}

type ownFile struct {
	afero.File
	fs   ownerFS
	path string
	read bool
}

func (o ownerFS) Stat(p string) (os.FileInfo, error) {
	fi, err := o.Fs.Stat(p)
	if err != nil {
		return nil, err
	}
	return o.info(p, fi), nil
}

func (o ownerFS) Open(p string) (afero.File, error) {
	f, err := o.Fs.Open(p)
	if err != nil {
		return nil, err
	}
	return &ownFile{File: f, fs: o, path: p}, nil
}

func newOwnerFS(t *testing.T, files map[string]statMeta) ownerFS {
	t.Helper()
	o := ownerFS{Fs: afero.NewMemMapFs(), meta: files}
	for p, f := range files {
		require.NoError(t, afero.WriteFile(o.Fs, p, []byte(f.body), 0o644))
	}
	return o
}

// Synthetic: the include targets a user could aim a java.security file they
// own at; the scan runs as root, so every target is readable to it.
func TestLoadIncludeGuard(t *testing.T) {
	const user, root = 1000, 0
	p := "/home/u/jdk/conf/security/java.security"
	tests := []struct {
		name   string
		target statMeta
		follow bool
	}{
		{"another owner, not world-readable", statMeta{root, 0o640, "root:$6$hash\n"}, false},
		{"another owner, world-readable", statMeta{root, 0o644, "a=1\n"}, false},
		{"same owner, private", statMeta{user, 0o600, "a=1\n"}, true},
		{"a device", statMeta{root, os.ModeDevice | os.ModeCharDevice | 0o666, "a=1\n"}, false},
		{"a named pipe", statMeta{user, os.ModeNamedPipe | 0o644, "a=1\n"}, false},
		{"too large", statMeta{user, 0o644, "a=" + strings.Repeat("x", maxFileSize) + "\n"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fsys := newOwnerFS(t, map[string]statMeta{
				p:             {user, 0o644, "include /etc/target\n"},
				"/etc/target": tc.target,
			})
			cfg, err := Load(fsys, p, JavaHome(p))
			require.NoError(t, err)
			if tc.follow {
				assert.Equal(t, []string{p, "/etc/target"}, cfg.Files)
				assert.Equal(t, "1", cfg.Properties["a"])
			} else {
				assert.Equal(t, []string{p}, cfg.Files)
				assert.Empty(t, cfg.Properties)
			}
		})
	}
}

// Synthetic: the owner compared is the one of the file doing the including,
// and a file other users can write includes nothing.
func TestLoadIncludeGuardChain(t *testing.T) {
	const user, root = 1000, 0
	p := "/usr/lib/jvm/jdk/conf/security/java.security"
	fsys := newOwnerFS(t, map[string]statMeta{
		p:                         {root, 0o644, "include /etc/java/site.security\n"},
		"/etc/java/site.security": {root, 0o644, "a=1\ninclude /home/u/extra.security\n"},
		"/home/u/extra.security":  {user, 0o644, "b=1\ninclude /etc/shadow\n"},
		"/etc/shadow":             {root, 0o640, "root:$6$hash\n"},
	})
	cfg, err := Load(fsys, p, JavaHome(p))
	require.NoError(t, err)
	assert.Equal(t, []string{p, "/etc/java/site.security"}, cfg.Files)
	assert.Equal(t, map[string]string{"a": "1"}, cfg.Properties)

	for _, mode := range []os.FileMode{0o664, 0o646} {
		fsys := newOwnerFS(t, map[string]statMeta{
			p:             {root, mode, "include /etc/shadow\n"},
			"/etc/shadow": {root, 0o640, "root:$6$hash\n"},
		})
		cfg, err := Load(fsys, p, JavaHome(p))
		require.NoError(t, err)
		assert.Equal(t, []string{p}, cfg.Files, "%o", mode)
	}
}

// Synthetic: an SSH connection without sudo reads files over SFTP, whose stat
// carries the owner in an *sftp.FileStat. Includes are followed, and the
// owner guard still applies.
func TestLoadIncludeSFTP(t *testing.T) {
	const user, root = 1000, 0
	p := "/usr/lib/jvm/jdk/conf/security/java.security"
	fsys := newOwnerFS(t, map[string]statMeta{
		p: {root, 0o644, "include extra.security\ninclude /home/u/x.security\n"},
		"/usr/lib/jvm/jdk/conf/security/extra.security": {root, 0o644, "jdk.tls.disabledAlgorithms=TLSv1.2\n"},
		"/home/u/x.security":                            {user, 0o644, "b=1\n"},
	})
	fsys.sftp = true
	cfg, err := Load(fsys, p, JavaHome(p))
	require.NoError(t, err)
	assert.Equal(t, []string{p, "/usr/lib/jvm/jdk/conf/security/extra.security"}, cfg.Files)
	assert.Equal(t, map[string]string{"jdk.tls.disabledAlgorithms": "TLSv1.2"}, cfg.Properties)
}

// Synthetic: a container image laid out like eclipse-temurin:25, with a
// java.security that includes a file next to it, read through the tar
// connection an image scan uses. Its stat carries the owner in a
// *tar.Header. Includes are followed, and the owner guard still applies.
func TestLoadIncludeContainerImage(t *testing.T) {
	const user, root = 1000, 0
	home := "opt/java/openjdk/conf/security/"
	archive := filepath.Join(t.TempDir(), "image.tar")
	f, err := os.Create(archive)
	require.NoError(t, err)
	tw := archivetar.NewWriter(f)
	for _, e := range []struct {
		name string
		uid  int
		body string
	}{
		{home + "java.security", root, "include extra.security\ninclude /home/u/x.security\n"},
		{home + "extra.security", root, "jdk.tls.disabledAlgorithms=TLSv1.2\n"},
		{"home/u/x.security", user, "b=1\n"},
	} {
		require.NoError(t, tw.WriteHeader(&archivetar.Header{
			Name: e.name, Typeflag: archivetar.TypeReg, Mode: 0o644, Uid: e.uid, Size: int64(len(e.body)),
		}))
		_, err = tw.Write([]byte(e.body))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, f.Close())

	conn, err := tar.NewConnection(0, &inventory.Config{
		Type:    "tar",
		Options: map[string]string{tar.OPTION_FILE: archive},
	}, &inventory.Asset{})
	require.NoError(t, err)
	t.Cleanup(conn.Close)

	p := "/" + home + "java.security"
	cfg, err := Load(conn.FileSystem(), p, JavaHome(p))
	require.NoError(t, err)
	assert.Equal(t, []string{p, "/" + home + "extra.security"}, cfg.Files)
	assert.Equal(t, map[string]string{"jdk.tls.disabledAlgorithms": "TLSv1.2"}, cfg.Properties)
}

// Layout measured: debian:13 with openjdk-21-jre-headless, scanned as a running
// container, 2026-12-09. The path's stat runs stat in the container: it
// reports the owner, and a symlink (the JDK's java.security links into /etc)
// with fs.ModeSymlink beside the target's mode. The open handle reports the
// Docker archive API's stat, which has no owner (uid -1), until its content
// is read; then the owner the copied archive names. Files are read, and
// includes (synthetic) are followed only to files of the same owner.
func TestLoadRunningContainer(t *testing.T) {
	const user, root = 1000, 0
	noOwner := int64(-1)
	p := "/usr/lib/jvm/java-21-openjdk-arm64/conf/security/java.security"
	fsys := newOwnerFS(t, map[string]statMeta{
		p: {uid: root, mode: 0o644, body: "include /etc/java-21-openjdk/security/extra.security\ninclude /home/u/x.security\n"},
		"/etc/java-21-openjdk/security/extra.security": {uid: root, mode: 0o644, body: "jdk.tls.disabledAlgorithms=SSLv3, TLSv1\n"},
		"/home/u/x.security":                           {uid: user, mode: 0o644, body: "b=1\n"},
		"/tmp/plain.security":                          {uid: root, mode: 0o644, body: "a=1\n"},
	})
	fsys.handleUID = &noOwner
	fsys.readUID = map[string]int64{
		p: root, "/etc/java-21-openjdk/security/extra.security": root,
		"/home/u/x.security": user, "/tmp/plain.security": root,
	}
	fsys.links = map[string]bool{p: true}

	cfg, err := Load(fsys, p, JavaHome(p))
	require.NoError(t, err)
	assert.Equal(t, []string{p, "/etc/java-21-openjdk/security/extra.security"}, cfg.Files)
	assert.Equal(t, map[string]string{"jdk.tls.disabledAlgorithms": "SSLv3, TLSv1"}, cfg.Properties)

	cfg, err = Load(fsys, "/tmp/plain.security", "")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"a": "1"}, cfg.Properties)
}

// Synthetic: a symlink to something other than a regular file is refused,
// and an open handle that reports another owner than the path did is refused.
func TestReadFileRefuses(t *testing.T) {
	fsys := newOwnerFS(t, map[string]statMeta{
		"/link-to-pipe": {uid: 0, mode: os.ModeNamedPipe | 0o644, body: "a=1\n"},
		"/f":            {uid: 0, mode: 0o644, body: "a=1\n"},
	})
	fsys.links = map[string]bool{"/link-to-pipe": true}
	_, err := Load(fsys, "/link-to-pipe", "")
	assert.ErrorIs(t, err, fs.ErrInvalid)

	other := int64(1000)
	fsys.handleUID = &other
	_, err = Load(fsys, "/f", "")
	assert.ErrorIs(t, err, fs.ErrPermission)
}

// Synthetic: on a handle that names its owner only after the read (a running
// container), a file whose owner changed between the path's stat and the
// read is refused, as is a handle that never names an owner where the path
// did.
func TestLoadOwnerKnownAfterRead(t *testing.T) {
	const user, root = 1000, 0
	noOwner := int64(-1)
	p := "/usr/lib/jvm/jdk/conf/security/java.security"
	files := map[string]statMeta{
		p:                     {root, 0o644, "include /etc/extra.security\nx=1\n"},
		"/etc/extra.security": {root, 0o644, "a=1\n"},
	}

	// the include is swapped for a file of another owner after its stat
	fsys := newOwnerFS(t, files)
	fsys.handleUID = &noOwner
	fsys.readUID = map[string]int64{p: root, "/etc/extra.security": user}
	cfg, err := Load(fsys, p, JavaHome(p))
	require.NoError(t, err)
	assert.Equal(t, []string{p}, cfg.Files)
	assert.Equal(t, map[string]string{"x": "1"}, cfg.Properties)

	// the file read is swapped too
	fsys.readUID = map[string]int64{p: user}
	_, err = Load(fsys, p, JavaHome(p))
	assert.ErrorIs(t, err, fs.ErrPermission)

	// the handle never names an owner
	fsys.readUID = nil
	_, err = Load(fsys, p, JavaHome(p))
	assert.ErrorIs(t, err, fs.ErrPermission)
}
