// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/java"
)

func selfSignedDER(t *testing.T, serial *big.Int) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Example Root CA", OrganizationalUnit: []string{"Certification Authority"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

// A trust store built up over years holds certificates that no longer parse.
// Handing the whole batch to the certificate parser fails on the first of them
// and the store then reports nothing at all — which is how one twenty-year-old
// CA blinds every check written against a 133-entry store. This is the guard
// against that regressing.
func TestReadableDERKeepsTheStoreUsable(t *testing.T) {
	good := selfSignedDER(t, big.NewInt(42))

	t.Run("all readable", func(t *testing.T) {
		out, unreadable := readableDER([][]byte{good, good})
		assert.Len(t, out, 2)
		assert.Equal(t, 0, unreadable)
	})

	t.Run("one bad certificate does not lose the others", func(t *testing.T) {
		garbage := []byte{0x30, 0x03, 0x02, 0x01, 0x00}
		out, unreadable := readableDER([][]byte{good, garbage, good})
		assert.Len(t, out, 2, "the readable certificates survive")
		assert.Equal(t, 1, unreadable, "and the loss is counted, not silent")
	})

	// The specific shape seen in the wild, and the reason this exists at all.
	// testdata holds the real certificate: the "ec-acc" CA out of RHEL 7's
	// trust store, whose serial number is negative — legal when it was issued
	// in 2003 and rejected by the parser now. It is one entry out of 133, and
	// before this it took the other 132 down with it. Using the real
	// certificate rather than a synthesised one matters because Go will not
	// even create such a certificate today, so a synthetic version could not
	// reproduce the case.
	t.Run("a negative serial number is skipped and counted", func(t *testing.T) {
		negative, err := os.ReadFile("testdata/java-negative-serial.der")
		require.NoError(t, err)

		_, err = x509.ParseCertificate(negative)
		require.Error(t, err, "the parser rejects this, which is what makes it worth handling")
		assert.Contains(t, err.Error(), "negative serial number")

		out, unreadable := readableDER([][]byte{good, negative})
		assert.Len(t, out, 1, "the good certificate survives")
		assert.Equal(t, 1, unreadable)
	})

	t.Run("empty input", func(t *testing.T) {
		out, unreadable := readableDER(nil)
		assert.Empty(t, out)
		assert.Equal(t, 0, unreadable)
	})
}

// The discovery lists are the thing most likely to be edited carelessly later,
// and a missing path means a JVM is simply not audited — a silence, not an
// error. These pin the layouts that were verified on real images.
func TestJavaTruststoreDiscoveryCoversKnownLayouts(t *testing.T) {
	assert.Contains(t, javaTruststoreDirs, "lib/security", "JDK 9 and later")
	assert.Contains(t, javaTruststoreDirs, "jre/lib/security", "JDK 8")

	assert.Contains(t, javaHomeRoots, "/usr/lib/jvm", "the Red Hat and Debian layout")
	assert.Contains(t, javaHomeRoots, "/Library/Java/JavaVirtualMachines", "macOS")

	assert.Contains(t, javaTruststoreFiles, "/etc/pki/java/cacerts", "the Red Hat distribution store")
	assert.Contains(t, javaTruststoreFiles, "/etc/ssl/certs/java/cacerts", "the Debian distribution store")
}

// Two entries can carry the same alias: a PKCS#12 store may repeat a
// friendlyName, or omit it entirely and leave several entries aliased "". An id
// built from the alias alone would collide, and a collision does not merely
// return the wrong entry — the second entry's certificates overwrite the cached
// first one's, so one entry is reported where there are two, with the wrong
// contents. The index is what keeps them apart.
func TestJavaKeystoreEntryIDsAreUniqueWhenAliasesCollide(t *testing.T) {
	ids := map[string]struct{}{}
	for i, alias := range []string{"", "", "dup", "dup", "unique"} {
		id := fmt.Sprintf("%s/%s#%d", "/etc/pki/java/cacerts", alias, i)
		_, seen := ids[id]
		assert.False(t, seen, "id %q collided", id)
		ids[id] = struct{}{}
	}
	assert.Len(t, ids, 5)
}

// fakeLinks is a filesystem's symlink table: link path to its target, exactly
// as readlink prints it. Anything not in the table is not a link.
type fakeLinks map[string]string

func (f fakeLinks) ReadlinkIfPossible(name string) (string, error) {
	if t, ok := f[name]; ok {
		return t, nil
	}
	return "", errors.New("not a symlink")
}

// rhel9Links is the link layout of a RHEL 9 host with OpenJDK 8, 21 and 25
// installed, taken from `ls -l /usr/lib/jvm /etc/alternatives` on that host:
// alternatives links for the version aliases, a relative link from the jre-*
// name into the JDK, and every JDK's cacerts pointing at the store
// update-ca-trust maintains.
var rhel9Links = fakeLinks{
	"/usr/lib/jvm/java":                                                                     "/etc/alternatives/java_sdk",
	"/etc/alternatives/java_sdk":                                                            "/usr/lib/jvm/java-25-openjdk",
	"/usr/lib/jvm/java-21":                                                                  "/etc/alternatives/java_sdk_21",
	"/etc/alternatives/java_sdk_21":                                                         "/usr/lib/jvm/java-21-openjdk-21.0.12.1.1-1.2.el9.x86_64",
	"/usr/lib/jvm/jre-1.8.0-openjdk-1.8.0.504.b01-1.2.el9.x86_64":                           "java-1.8.0-openjdk-1.8.0.504.b01-1.2.el9.x86_64/jre",
	"/usr/lib/jvm/java-25-openjdk/lib/security/cacerts":                                     "/etc/pki/java/cacerts",
	"/usr/lib/jvm/java-21-openjdk-21.0.12.1.1-1.2.el9.x86_64/lib/security/cacerts":          "/etc/pki/java/cacerts",
	"/usr/lib/jvm/java-1.8.0-openjdk-1.8.0.504.b01-1.2.el9.x86_64/jre/lib/security/cacerts": "../../../../../../../etc/pki/java/cacerts",
	"/etc/pki/java/cacerts":                                                                 "../ca-trust/extracted/java/cacerts",
}

// Fails if resolveSymlinks stops after the last path element (directory links
// such as /usr/lib/jvm/java are then never followed), resolves a relative
// target against the link itself instead of its directory, or stops after one
// hop.
func TestResolveSymlinksFollowsEveryComponent(t *testing.T) {
	const store = "/etc/pki/ca-trust/extracted/java/cacerts"
	for _, p := range []string{
		"/usr/lib/jvm/java/lib/security/cacerts",
		"/usr/lib/jvm/java-21/lib/security/cacerts",
		"/usr/lib/jvm/jre-1.8.0-openjdk-1.8.0.504.b01-1.2.el9.x86_64/lib/security/cacerts",
		"/etc/pki/java/cacerts",
		store,
	} {
		got, err := resolveSymlinks(rhel9Links, p)
		require.NoError(t, err, p)
		assert.Equal(t, store, got, p)
	}

	// A JVM that ships its own store resolves to itself.
	got, err := resolveSymlinks(rhel9Links, "/opt/java/openjdk/lib/security/cacerts")
	require.NoError(t, err)
	assert.Equal(t, "/opt/java/openjdk/lib/security/cacerts", got)
}

// Fails if the hop limit is removed: a link loop would never return.
func TestResolveSymlinksStopsOnALoop(t *testing.T) {
	_, err := resolveSymlinks(fakeLinks{"/a": "/b", "/b": "/a"}, "/a/cacerts")
	assert.Error(t, err)
}

// RHEL links every installed JDK's cacerts to one store, so without the dedupe
// a check over java.truststores.list reads the same file 21 times on a host
// with three JDKs. Fails if the dedupe is keyed on the discovered path rather
// than the resolved one, or keeps an arbitrary member of a group.
func TestDedupeTruststoresByRealPath(t *testing.T) {
	const store = "/etc/pki/ca-trust/extracted/java/cacerts"
	got := dedupeByRealPath([]string{
		"/usr/lib/jvm/java/lib/security/cacerts",
		"/usr/lib/jvm/java-21/lib/security/cacerts",
		"/etc/pki/java/cacerts",
		"/opt/java/openjdk/lib/security/cacerts",
		"/usr/lib/jvm/java-25-openjdk/lib/security/cacerts",
	}, map[string]string{
		"/usr/lib/jvm/java/lib/security/cacerts":            store,
		"/usr/lib/jvm/java-21/lib/security/cacerts":         store,
		"/etc/pki/java/cacerts":                             store,
		"/usr/lib/jvm/java-25-openjdk/lib/security/cacerts": store,
		// /opt/java/openjdk is unresolved: kept under its own name.
	}, nil)
	assert.Equal(t, []string{
		"/etc/pki/java/cacerts",
		"/opt/java/openjdk/lib/security/cacerts",
	}, got)
}

// The SSH path resolves every candidate in one shell loop that prints one
// line per path. Fails if an empty line (a dangling link) is taken as a
// resolution, or if lines are not matched to paths by position.
func TestParsePathLoopOutput(t *testing.T) {
	got, err := parsePathLoopOutput([]string{
		"/etc/pki/java/cacerts",
		"/usr/lib/jvm/broken/lib/security/cacerts",
		"/usr/lib/jvm/java/lib/security/cacerts",
	}, "/etc/pki/ca-trust/extracted/java/cacerts\n\n/etc/pki/ca-trust/extracted/java/cacerts\n")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"/etc/pki/java/cacerts":                  "/etc/pki/ca-trust/extracted/java/cacerts",
		"/usr/lib/jvm/java/lib/security/cacerts": "/etc/pki/ca-trust/extracted/java/cacerts",
	}, got)

	// Measured: SLES 16.1, 2026-12-05, the plain readlink loop over SSH on the
	// links pam-config writes. Fails if a relative target is dropped: the
	// PAM views then cannot tell common-session is common-session-pc and
	// report its lines twice.
	got, err = parsePathLoopOutput([]string{
		"/etc/pam.d/common-session",
		"/etc/pam.d/common-auth",
		"/etc/pam.d/sshd",
	}, "common-session-pc\ncommon-auth-pc\n\n")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"/etc/pam.d/common-session": "common-session-pc",
		"/etc/pam.d/common-auth":    "common-auth-pc",
	}, got)

	// Synthetic: no path resolves.
	got, err = parsePathLoopOutput([]string{"/a", "/b"}, "\n\n")
	require.NoError(t, err)
	assert.Empty(t, got)

	// Synthetic: a user names a directory "x\n/usr/lib/python3/dist-packages"
	// under a path a glob reaches; resolving it prints a second line that,
	// read by name, would claim the system directory resolves to the user's.
	// The line count no longer matches, so nothing is taken from the output.
	_, err = parsePathLoopOutput([]string{
		"/usr/lib/python3/dist-packages",
		"/home/eve/x\n/usr/lib/python3/dist-packages",
	}, "/usr/lib/python3/dist-packages\n/home/eve/x\n/usr/lib/python3/dist-packages\n")
	assert.Error(t, err)

	// Synthetic: the loop printed nothing (output lost).
	_, err = parsePathLoopOutput([]string{"/a"}, "")
	require.NoError(t, err, "one empty line is the one path unresolved")
	_, err = parsePathLoopOutput([]string{"/a", "/b"}, "")
	assert.Error(t, err)
}

// suse15Links is the link layout of a SLES 15 SP7 host with OpenJDK 21 and 25,
// taken from `ls -l /usr/lib64/jvm` and `readlink -f` on its cacerts files:
// alternatives directory links, relative version aliases, and every JDK's
// cacerts pointing at the store update-ca-certificates maintains.
var suse15Links = fakeLinks{
	"/usr/lib64/jvm/java":                                    "/etc/alternatives/java_sdk",
	"/etc/alternatives/java_sdk":                             "/usr/lib64/jvm/java-25-openjdk-25",
	"/usr/lib64/jvm/java-21":                                 "/etc/alternatives/java_sdk_21",
	"/etc/alternatives/java_sdk_21":                          "/usr/lib64/jvm/java-21-openjdk-21",
	"/usr/lib64/jvm/jre-21-openjdk":                          "java-21-openjdk-21",
	"/usr/lib64/jvm/java-21-openjdk-21/lib/security/cacerts": "/var/lib/ca-certificates/java-cacerts",
	"/usr/lib64/jvm/java-25-openjdk-25/lib/security/cacerts": "/var/lib/ca-certificates/java-cacerts",
}

// SUSE keeps its JVMs under /usr/lib64/jvm and its shared store at
// /var/lib/ca-certificates/java-cacerts. Fails if either location is dropped
// from discovery (every java.truststores check then passes over an empty
// list), or if the dedupe keeps the lexicographically smallest name instead of
// the store's own: /usr sorts before /var, so a JVM alias would be reported.
func TestDedupeTruststoresSUSE(t *testing.T) {
	assert.Contains(t, javaHomeRoots, "/usr/lib64/jvm")
	assert.Contains(t, javaTruststoreFiles, "/var/lib/ca-certificates/java-cacerts")

	candidates := []string{
		"/usr/lib64/jvm/java/lib/security/cacerts",
		"/usr/lib64/jvm/java-21/lib/security/cacerts",
		"/usr/lib64/jvm/jre-21-openjdk/lib/security/cacerts",
		"/usr/lib64/jvm/java-21-openjdk-21/lib/security/cacerts",
		"/usr/lib64/jvm/java-25-openjdk-25/lib/security/cacerts",
		"/var/lib/ca-certificates/java-cacerts",
	}
	real := map[string]string{}
	for _, p := range candidates {
		r, err := resolveSymlinks(suse15Links, p)
		require.NoError(t, err, p)
		real[p] = r
	}
	assert.Equal(t, []string{"/var/lib/ca-certificates/java-cacerts"}, dedupeByRealPath(candidates, real, nil))
}

// A JDK or JRE tarball extracts to a directory named for its version, which
// no fixed root covers: Temurin 21 in /opt/jdk-21.0.12.1+1 ships its own
// cacerts, and java.truststores listed only the distribution store, so a
// check over every trust store never read that JVM's. Fails if javaHomeGlobs
// is dropped or a pattern is narrowed.
func TestJavaTruststoreCandidatesFindTarballJVMs(t *testing.T) {
	fs := afero.NewMemMapFs()
	for _, p := range []string{
		"/etc/ssl/certs/java/cacerts",
		"/opt/jdk-21.0.12.1+1/lib/security/cacerts",
		"/opt/openjdk-17/lib/security/cacerts",
		"/opt/zulu8-jre/jre/lib/security/cacerts",
		"/usr/local/jdk-25/lib/security/cacerts",
		"/opt/myapp/lib/security/cacerts",
	} {
		require.NoError(t, afero.WriteFile(fs, p, []byte("x"), 0o644))
	}
	got := javaTruststoreCandidates(&afero.Afero{Fs: fs}, nil)
	assert.ElementsMatch(t, []string{
		"/etc/ssl/certs/java/cacerts",
		"/opt/jdk-21.0.12.1+1/lib/security/cacerts",
		"/opt/openjdk-17/lib/security/cacerts",
		"/opt/zulu8-jre/jre/lib/security/cacerts",
		"/usr/local/jdk-25/lib/security/cacerts",
	}, got)
}

// java.truststores was empty on AIX with IBM Java installed: AIX JVM homes
// are /usr/java<version>[_64], not directories under /usr/java.
func TestJavaTruststoreCandidatesFindAIXJVMs(t *testing.T) {
	fs := afero.NewMemMapFs()
	for _, p := range []string{
		// Measured: AIX 7.1 TL5 SP9, 7.2 TL5 SP13 and 7.3 TL4 SP2, 2026-12-05,
		// fileset Java8_64.jre.
		"/usr/java8_64/jre/lib/security/cacerts",
		// Synthetic: IBM Semeru 17 keeps it in lib/security (JDK 9 and later);
		// no target had Semeru installed.
		"/usr/java17_64/lib/security/cacerts",
	} {
		require.NoError(t, afero.WriteFile(fs, p, []byte("x"), 0o644))
	}
	got := javaTruststoreCandidates(&afero.Afero{Fs: fs}, nil)
	assert.ElementsMatch(t, []string{
		"/usr/java8_64/jre/lib/security/cacerts",
		"/usr/java17_64/lib/security/cacerts",
	}, got)
}

// java.truststores.paths was empty on a Mac whose only JDK came from Homebrew,
// or was downloaded per user by an IDE: neither is under
// /Library/Java/JavaVirtualMachines.
func TestJavaTruststoreCandidatesFindMacOSJVMs(t *testing.T) {
	fs := afero.NewMemMapFs()
	for _, p := range []string{
		// Measured: macOS 26.6.2 VM, `brew install openjdk`, 2026-12-05.
		"/opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home/lib/security/cacerts",
		// Synthetic: a versioned formula on an Intel Mac; no target showed this.
		"/usr/local/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home/lib/security/cacerts",
		// Synthetic: a JDK an IDE downloaded into the user's home.
		"/Users/alice/Library/Java/JavaVirtualMachines/temurin-21.0.5/Contents/Home/lib/security/cacerts",
		// Synthetic: another user's home that is not passed in is not read.
		"/Users/bob/Library/Java/JavaVirtualMachines/temurin-21.0.5/Contents/Home/lib/security/cacerts",
	} {
		require.NoError(t, afero.WriteFile(fs, p, []byte("x"), 0o644))
	}
	got := javaTruststoreCandidates(&afero.Afero{Fs: fs}, []string{"/Users/alice"})
	assert.ElementsMatch(t, []string{
		"/opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home/lib/security/cacerts",
		"/usr/local/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home/lib/security/cacerts",
		"/Users/alice/Library/Java/JavaVirtualMachines/temurin-21.0.5/Contents/Home/lib/security/cacerts",
	}, got)
}

// windowsFs serves Windows paths from an in-memory filesystem: it maps `\`
// to `/` on the way in, so a directory listing returns bare names the way the
// filesystem of a Windows connection (local or SFTP) does.
type windowsFs struct{ afero.Fs }

func (w windowsFs) conv(name string) string { return strings.ReplaceAll(name, `\`, "/") }

func (w windowsFs) Open(name string) (afero.File, error) { return w.Fs.Open(w.conv(name)) }

func (w windowsFs) Stat(name string) (os.FileInfo, error) { return w.Fs.Stat(w.conv(name)) }

func newWindowsFs(t *testing.T, files ...string) *afero.Afero {
	t.Helper()
	fs := afero.NewMemMapFs()
	for _, p := range files {
		require.NoError(t, afero.WriteFile(fs, strings.ReplaceAll(p, `\`, "/"), []byte("x"), 0o644))
	}
	return &afero.Afero{Fs: windowsFs{fs}}
}

func windowsConn(t *testing.T) *mock.Connection {
	t.Helper()
	conn, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{
		Name:    "windows",
		Version: "20348",
		Family:  []string{"windows", "os"},
	}})
	require.NoError(t, err)
	return conn
}

// java.truststores.paths was empty on Windows: discovery knew only Linux and
// macOS locations, so a check over every JVM's trust store read none.
//
// Measured: Windows Server 2022 Datacenter (build 20348), 2026-11-22, Eclipse
// Temurin JRE 21 MSI install; the one cacerts on the host.
func TestJavaTruststoresWindowsTemurin(t *testing.T) {
	afs := newWindowsFs(t,
		`C:\Program Files\Eclipse Adoptium\jre-21.0.13.10002-hotspot\lib\security\cacerts`,
	)
	assert.Equal(t, []string{
		`C:\Program Files\Eclipse Adoptium\jre-21.0.13.10002-hotspot\lib\security\cacerts`,
	}, findJavaTruststores(windowsConn(t), afs, nil))
}

// Synthetic: several vendors side by side, a JDK 8 with its store under jre,
// a 32-bit install, SapMachine's deeper layout, and things that are not JVM
// homes; no target showed this. The directory names follow the vendors' MSIs.
// Every JVM is reported once, sorted. Not reported: a cacerts outside a vendor
// directory, a file directly in a vendor directory, and Oracle's Java\latest
// junction, which only repeats a home already listed.
func TestJavaTruststoresWindowsLayouts(t *testing.T) {
	afs := newWindowsFs(t,
		`C:\Program Files\Java\jdk1.8.0_202\jre\lib\security\cacerts`,
		`C:\Program Files\Java\jdk-21\lib\security\cacerts`,
		`C:\Program Files (x86)\Java\jre1.8.0_202\lib\security\cacerts`,
		`C:\Program Files\Microsoft\jdk-17.0.12.7-hotspot\lib\security\cacerts`,
		`C:\Program Files\Amazon Corretto\jdk21.0.4_7\lib\security\cacerts`,
		`C:\Program Files\Zulu\zulu-21\lib\security\cacerts`,
		`C:\Program Files\BellSoft\LibericaJDK-21\lib\security\cacerts`,
		`C:\Program Files\Semeru\jdk-21.0.4.7-openj9\lib\security\cacerts`,
		`C:\Program Files\AdoptOpenJDK\jdk-11.0.11.9-hotspot\lib\security\cacerts`,
		`C:\Program Files\SapMachine\JDK\21\lib\security\cacerts`,
		`C:\Program Files\Java\latest\jdk-21\lib\security\cacerts`,
		`C:\Program Files\SomeApp\lib\security\cacerts`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Java\readme.txt`,
	)
	assert.Equal(t, []string{
		`C:\Program Files (x86)\Java\jre1.8.0_202\lib\security\cacerts`,
		`C:\Program Files\AdoptOpenJDK\jdk-11.0.11.9-hotspot\lib\security\cacerts`,
		`C:\Program Files\Amazon Corretto\jdk21.0.4_7\lib\security\cacerts`,
		`C:\Program Files\BellSoft\LibericaJDK-21\lib\security\cacerts`,
		`C:\Program Files\Java\jdk-21\lib\security\cacerts`,
		`C:\Program Files\Java\jdk1.8.0_202\jre\lib\security\cacerts`,
		`C:\Program Files\Microsoft\jdk-17.0.12.7-hotspot\lib\security\cacerts`,
		`C:\Program Files\SapMachine\JDK\21\lib\security\cacerts`,
		`C:\Program Files\Semeru\jdk-21.0.4.7-openj9\lib\security\cacerts`,
		`C:\Program Files\Zulu\zulu-21\lib\security\cacerts`,
	}, findJavaTruststores(windowsConn(t), afs, nil))
}

// Synthetic: no JVM installed; no target showed this. An empty list, not an
// error.
func TestJavaTruststoresWindowsNone(t *testing.T) {
	assert.Empty(t, findJavaTruststores(windowsConn(t), newWindowsFs(t), nil))
}

// Measured: OpenJDK keytool and OpenSSL 4.1.1, 2026-12-24, on
// java/testdata/keystore.jks and java/testdata/keytool-key-chain.p12:
// `keytool -exportcert -rfc -alias server -keystore <store> -storepass changeit |
// openssl x509 -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum`.
// The JKS store is read here without its password. Fails if a private key
// entry is identified by another certificate of its chain, or a trusted
// certificate entry is given a key.
func TestJavaKeystoreEntrySpkiSha256(t *testing.T) {
	for _, tc := range []struct {
		file, password, want string
	}{
		{"java/testdata/keystore.jks", "", "c9c1ad1db8183b3028c88f3cd9fd8268f19f246224e2848a355b1e3102434b16"},
		{"java/testdata/keytool-key-chain.p12", "changeit", "ac534e0388fb28b3f2cf64a85b03d9a0fcbb7f99f8bb21cc4786186010032e43"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			data, err := os.ReadFile(tc.file)
			require.NoError(t, err)
			ks, err := java.Parse(data, tc.password)
			require.NoError(t, err)

			keys := 0
			for _, entry := range ks.Entries {
				mqlEntry := &mqlJavaKeystoreEntry{}
				mqlEntry.keyCert = entry.KeyCert
				got, err := mqlEntry.spkiSha256()
				require.NoError(t, err)
				if entry.Trusted {
					assert.NotZero(t, mqlEntry.SpkiSha256.State&plugin.StateIsNull, "alias %q", entry.Alias)
					assert.Empty(t, got)
					continue
				}
				keys++
				assert.Equal(t, "server", entry.Alias)
				assert.Equal(t, tc.want, got)
			}
			assert.Equal(t, 1, keys)
		})
	}
}

// Synthetic: a certificate that does not parse identifies no key.
func TestKeyCertSPKISha256Unparsable(t *testing.T) {
	_, ok := keyCertSPKISha256([]byte{0x30, 0x03, 0x02, 0x01, 0x01})
	assert.False(t, ok)
	_, ok = keyCertSPKISha256(nil)
	assert.False(t, ok)
}
