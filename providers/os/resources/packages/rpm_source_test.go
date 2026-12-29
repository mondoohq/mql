// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bytes"
	"compress/gzip"
	"errors"
	iofs "io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/ulikunitz/xz"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// The fixtures under testdata/source/rpm are taken from real systems:
//
//   - */*.hdr are single package headers as the rpm database stores them,
//     cut out of: an almalinux:9 container with EPEL and Docker's repository
//     added (sqlite), almalinux:8 and amazonlinux:2 as pulled (Berkeley DB),
//     registry.suse.com/bci/bci-base:15.6, 15.7 and 16.0 with icinga2-bin from
//     openSUSE:Backports and fish from an OBS project added (NDB), the
//     toolbox images of SUSE Linux Micro 6.0 and openSUSE Leap Micro 6.0
//     (NDB) and photon:5.0 (sqlite).
//   - keys/ are the key files each distribution's key package installs,
//     prefixed with the distribution.
//   - history/ holds dnf4's history from the almalinux:9 container and
//     dnf5's from fedora:44, trimmed to a few packages, and zypper's log
//     from opensuse/leap:15.6.
//   - yumdb/ holds amazonlinux:2 yumdb entries, repos/ .repo files as the
//     repositories' setup instructions wrote them.
const rpmFixtures = "testdata/source/rpm"

func readHeader(t *testing.T, name string) rpmHeader {
	t.Helper()
	data, err := os.ReadFile(path.Join(rpmFixtures, name))
	require.NoError(t, err)
	h, err := parseRpmHeader(data)
	require.NoError(t, err)
	return h
}

// keyFS places a distribution's key files where its key package's header says
// they belong.
func keyFS(t *testing.T, keyPkg rpmHeader, distro string) afero.Fs {
	t.Helper()
	fs := afero.NewMemMapFs()
	entries, err := os.ReadDir(path.Join(rpmFixtures, "keys"))
	require.NoError(t, err)
	placed := 0
	for _, e := range entries {
		base, ok := strings.CutPrefix(e.Name(), distro+"-")
		if !ok {
			continue
		}
		for _, f := range keyPkg.files {
			if filepath.Base(f) == base {
				data, err := os.ReadFile(path.Join(rpmFixtures, "keys", e.Name()))
				require.NoError(t, err)
				require.NoError(t, afero.WriteFile(fs, f, data, 0o644))
				placed++
			}
		}
	}
	require.NotZero(t, placed, "a key file of %s must be among the files %s installed", distro, keyPkg.name)
	return fs
}

func TestParseRpmHeader(t *testing.T) {
	tree := readHeader(t, "alma9/tree.hdr")
	assert.Equal(t, "tree", tree.name)
	assert.Equal(t, "1.8.0", tree.version)
	assert.Equal(t, "10.el9", tree.release)
	assert.Equal(t, "aarch64", tree.arch)
	assert.Nil(t, tree.epoch, "tree carries no epoch")
	assert.Contains(t, tree.issuers, "D36CB86CB86B3716", "signed by the AlmaLinux 9 key")
	assert.Contains(t, tree.files, "/usr/bin/tree")
	assert.Equal(t, rpmKey("tree", "1.8.0-10.el9", "aarch64"), tree.key())

	docker := readHeader(t, "alma9/docker-ce-cli.hdr")
	require.NotNil(t, docker.epoch)
	assert.Equal(t, rpmKey("docker-ce-cli", "1:29.8.2-1.el9", "aarch64"), docker.key(), "the epoch is part of the version")
	assert.Contains(t, docker.issuers, "C52FEB6B621E9F35", "signed by Docker's key")

	local := readHeader(t, "alma9/acme-agent.hdr")
	assert.Empty(t, local.issuers, "a locally built package is unsigned")

	_, err := parseRpmHeader([]byte{0, 0, 0, 9, 0, 0, 0, 1})
	assert.Error(t, err, "counts that run past the blob")

	// a string array whose count claims four billion entries in a few bytes
	// must not allocate for them
	blob := []byte{
		0, 0, 0, 1, 0, 0, 0, 4, // one entry, four data bytes
		0, 0, 0x04, 0x5d, 0, 0, 0, 8, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, // BASENAMES, STRING_ARRAY, offset 0, count 2^32-1
		'a', 0, 'b', 0,
	}
	h, err := parseRpmHeader(blob)
	require.NoError(t, err)
	assert.Empty(t, h.files)
	_, err = parseRpmHeader(nil)
	assert.Error(t, err)
}

func TestRpmOSKeys(t *testing.T) {
	tests := []struct {
		name, distro, keyPkg string
		signed, other        []string
	}{
		{"almalinux 9", "alma9", "alma9/almalinux-gpg-keys.hdr", []string{"alma9/tree.hdr", "alma9/epel-release.hdr"}, []string{"alma9/docker-ce-cli.hdr", "alma9/acme-agent.hdr"}},
		// 61 of AlmaLinux 8's base packages are signed with a subkey
		{"almalinux 8, signed by a subkey", "alma8", "", []string{"alma8/basesystem.hdr"}, nil},
		{"amazon linux 2, Berkeley DB", "al2", "al2/system-release.hdr", []string{"al2/basesystem.hdr"}, nil},
		{"sles 15.6, NDB", "sles156", "sles156/suse-build-key.hdr", []string{"sles156/libz1.hdr"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var fs afero.Fs
			var headers []rpmHeader
			var pkgs []string
			if tc.keyPkg != "" {
				kp := readHeader(t, tc.keyPkg)
				fs = keyFS(t, kp, tc.distro)
				headers = append(headers, kp)
				pkgs = []string{kp.name}
			} else {
				// almalinux:8 keeps its key in almalinux-release, whose header
				// is not a fixture; place the file the package installs
				fs = afero.NewMemMapFs()
				data, err := os.ReadFile(path.Join(rpmFixtures, "keys", "alma8-RPM-GPG-KEY-AlmaLinux"))
				require.NoError(t, err)
				require.NoError(t, afero.WriteFile(fs, "/etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux", data, 0o644))
				headers = append(headers, rpmHeader{name: "almalinux-release", files: []string{"/etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux"}})
				pkgs = []string{"almalinux-release"}
			}
			keys, known := rpmOSKeys(newLocalSourceFiles(fs), headers, pkgs)
			require.True(t, known)
			if tc.distro == "alma8" {
				// the key file's second armored block holds the 2023 key,
				// which signs every package built since the 2021 key expired
				assert.True(t, keys.signedBy([]string{"2AE81E8ACED7258B"}))
			}
			for _, s := range tc.signed {
				assert.True(t, keys.signedBy(readHeader(t, s).issuers), s)
			}
			for _, o := range tc.other {
				assert.False(t, keys.signedBy(readHeader(t, o).issuers), o)
			}
		})
	}

	t.Run("a key package that is not on the list is not trusted", func(t *testing.T) {
		kp := readHeader(t, "alma9/almalinux-gpg-keys.hdr")
		fs := keyFS(t, kp, "alma9")
		_, known := rpmOSKeys(newLocalSourceFiles(fs), []rpmHeader{kp}, []string{"epel-release"})
		assert.False(t, known)
	})
}

func TestRpmSourceGpgPubkey(t *testing.T) {
	kp := readHeader(t, "photon5/photon-repos.hdr")
	fs := keyFS(t, kp, "photon5")
	keys, known := rpmOSKeys(newLocalSourceFiles(fs), []rpmHeader{kp}, []string{"photon-repos"})
	require.True(t, known)

	// Photon names its imported keys by their full fingerprint
	for _, f := range []string{"photon5/gpg-pubkey.hdr", "photon5/gpg-pubkey-2.hdr"} {
		h := readHeader(t, f)
		require.Equal(t, "gpg-pubkey", h.name)
		pkg := Package{Name: h.name, Version: h.version + "-" + h.release, Arch: h.arch, Format: RpmPkgFormat}
		got := rpmSource(&pkg, &h, keys, known, nil, false, nil, nil)
		require.NotNil(t, got.OSProvided, f)
		assert.True(t, *got.OSProvided, "%s: version %s", f, h.version)
	}
	// AlmaLinux names them by short ID
	assert.True(t, openPGPKeys{"7FCC7D46ACCC4CF8": nil}.hasKeyID("accc4cf8"))
	assert.False(t, openPGPKeys{"7FCC7D46ACCC4CF8": nil}.hasKeyID("0000cf8"))
}

func TestRpmSourceDecisions(t *testing.T) {
	kp := readHeader(t, "alma9/almalinux-gpg-keys.hdr")
	fs := keyFS(t, kp, "alma9")
	keys, known := rpmOSKeys(newLocalSourceFiles(fs), []rpmHeader{kp}, []string{"almalinux-gpg-keys"})
	require.True(t, known)

	history := map[string]string{
		rpmKey("tree", "1.8.0-10.el9", "aarch64"):            "baseos",
		rpmKey("docker-ce-cli", "1:29.8.2-1.el9", "aarch64"): "docker-ce-stable",
		rpmKey("acme-agent", "1.2.3-1", "noarch"):            "@commandline",
	}
	urls := map[string]string{"docker-ce-stable": "https://download.docker.com/linux/rhel/$releasever/$basearch/stable"}

	pkg := func(h rpmHeader) Package {
		return Package{Name: h.name, Version: strings.TrimPrefix(strings.TrimPrefix(h.key(), h.name+"\x00"), ""), Arch: h.arch, Format: RpmPkgFormat}
	}
	run := func(file string, hist map[string]string) Source {
		h := readHeader(t, file)
		p := pkg(h)
		parts := strings.Split(h.key(), "\x00")
		p.Version = parts[1]
		return rpmSource(&p, &h, keys, known, hist, false, nil, urls)
	}

	assert.Equal(t, Source{OSProvided: osProvided(true), Channel: ChannelOS, Name: "baseos"}, run("alma9/tree.hdr", history))
	// an OS package installed with rpm -i has no history, and is still the OS's
	assert.Equal(t, Source{OSProvided: osProvided(true), Channel: ChannelOS}, run("alma9/tree.hdr", nil))
	assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelVendorRepository, Name: "docker-ce-stable", URL: urls["docker-ce-stable"]}, run("alma9/docker-ce-cli.hdr", history))
	assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelDirect}, run("alma9/acme-agent.hdr", history))
	// a history that exists and does not name the package: it came from a file
	assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelDirect}, run("alma9/docker-ce-cli.hdr", map[string]string{}))
	// no history at all (deleted from an image, or never written) cannot say
	// the package was installed from a file
	assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelUnknown}, run("alma9/docker-ce-cli.hdr", nil))

	// without the distribution's keys nothing is decided, the repository is
	// still reported
	h := readHeader(t, "alma9/docker-ce-cli.hdr")
	p := Package{Name: h.name, Version: "1:29.8.2-1.el9", Arch: h.arch, Format: RpmPkgFormat}
	got := rpmSource(&p, &h, openPGPKeys{}, false, history, false, nil, urls)
	assert.Nil(t, got.OSProvided)
	assert.Equal(t, "docker-ce-stable", got.Name)
}

// A history that could not be read is not a history without the package: a
// package from a repository would read as installed from a file. Every
// source that depends on the history is the error; the signature still
// decides osProvided.
//
// Synthetic: the headers and keys are the almalinux:9 fixtures, the history
// error is injected. The live case is SLES 16.1 as non-root (see
// TestReadZyppHistory), whose headers are not among the fixtures.
func TestRpmSourceUnreadableHistory(t *testing.T) {
	kp := readHeader(t, "alma9/almalinux-gpg-keys.hdr")
	fs := keyFS(t, kp, "alma9")
	keys, known := rpmOSKeys(newLocalSourceFiles(fs), []rpmHeader{kp}, []string{"almalinux-gpg-keys"})
	require.True(t, known)
	denied := llx.Forbidden(errors.New("cannot read zypper's install history"))

	run := func(file string, keys openPGPKeys, known bool) Source {
		h := readHeader(t, file)
		parts := strings.Split(h.key(), "\x00")
		p := Package{Name: h.name, Version: parts[1], Arch: h.arch, Format: RpmPkgFormat}
		return rpmSource(&p, &h, keys, known, nil, false, denied, nil)
	}

	assert.Equal(t, Source{OSProvided: osProvided(false), Err: denied}, run("alma9/docker-ce-cli.hdr", keys, known))
	assert.Equal(t, Source{OSProvided: osProvided(true), Err: denied}, run("alma9/tree.hdr", keys, known))
	assert.Equal(t, Source{Err: denied}, run("alma9/docker-ce-cli.hdr", openPGPKeys{}, false))

	// imported keys do not come from a repository
	h := readHeader(t, "photon5/gpg-pubkey.hdr")
	pkg := Package{Name: h.name, Version: h.version + "-" + h.release, Arch: h.arch, Format: RpmPkgFormat}
	assert.NoError(t, rpmSource(&pkg, &h, keys, known, nil, false, denied, nil).Err)
}

func TestReportedRepoID(t *testing.T) {
	assert.Equal(t, "baseos", reportedRepoID("baseos"))
	assert.Equal(t, "", reportedRepoID("@commandline"))
	assert.Equal(t, "", reportedRepoID("@System"))
	assert.Equal(t, "", reportedRepoID("_tmpRPMcache_"))
	assert.Equal(t, "", reportedRepoID("/evlocal-1.0-1.noarch"), "yum records a local file as its path")
	// fedora:44's image build repository
	assert.Equal(t, "", reportedRepoID("f6ae26d2709140ec8807dba8ce4e3091"))
	assert.Equal(t, "updates", reportedRepoID("updates"))
}

func TestQueryDnfHistory(t *testing.T) {
	t.Run("dnf4", func(t *testing.T) {
		got, err := queryDnfHistory(path.Join(rpmFixtures, "history", "dnf4-almalinux9-history.sqlite"))
		require.NoError(t, err)
		assert.Equal(t, "baseos", got[rpmKey("bash", "5.1.8-9.el9", "aarch64")])
		assert.Equal(t, "extras", got[rpmKey("epel-release", "9-9.el9", "noarch")])
		assert.Equal(t, "epel", got[rpmKey("htop", "3.3.0-1.el9", "aarch64")])
		assert.Equal(t, "docker-ce-stable", got[rpmKey("docker-ce-cli", "1:29.8.2-1.el9", "aarch64")])
		assert.Equal(t, "@commandline", got[rpmKey("evlocal", "1.0-1", "noarch")])
	})
	t.Run("dnf5", func(t *testing.T) {
		got, err := queryDnfHistory(path.Join(rpmFixtures, "history", "dnf5-fedora44-transaction_history.sqlite"))
		require.NoError(t, err)
		assert.Equal(t, "f6ae26d2709140ec8807dba8ce4e3091", got[rpmKey("bash", "5.3.9-3.fc44", "aarch64")])
		assert.Equal(t, "@commandline", got[rpmKey("evlocal", "1.0-1", "noarch")])
	})
}

func TestParseZyppHistory(t *testing.T) {
	data, err := os.ReadFile(path.Join(rpmFixtures, "history", "zypp-history-leap156"))
	require.NoError(t, err)
	got := parseZyppHistory(data)
	assert.Equal(t, "repo-oss", got[rpmKey("file", "5.32-7.14.1", "aarch64")])
	assert.Equal(t, "repo-sle-update", got[rpmKey("libexpat1", "2.7.1-150400.3.37.1", "aarch64")])
	for k, v := range got {
		assert.NotEmpty(t, v, k)
	}
}

// Measured: SLES 16.1 (x86_64), 2026-12-05. /var/log/zypp is
// drwxr-x--- root root, so a non-root scan cannot open the log; root reads
// these lines, the OpenZFS packages from the OBS filesystems repository.
const zyppHistorySles161 = `2026-12-05 16:47:37|install|libzfs_core3|2.4.4-lp161.3.3|x86_64||g05-filesystems|22900a5559716c9c5a80560361f7b91848b75e895e7fb158344b4ac3fef4a11f3f4921d525e5635df5d79e6cf341ebc876e1bae0566f5559ba07216a4177cb62|
2026-12-05 16:47:44|install|zfs|2.4.4-lp161.3.3|x86_64|root@ip-172-17-2-165|g05-filesystems|72a431e1e92351d6163eb2f82989ccbc8e841ed571881842679ac8a78a8d6315d73d10e583ecd03901ec1657aae255098d9d7d74cac60d1173fc80ea31e9ca85|
`

func TestReadZyppHistory(t *testing.T) {
	mem := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mem, zyppHistoryLog, []byte(zyppHistorySles161), 0o644))

	got, _, err := readZyppHistory(mem)
	require.NoError(t, err)
	assert.Equal(t, "g05-filesystems", got[rpmKey("zfs", "2.4.4-lp161.3.3", "x86_64")])

	_, _, err = readZyppHistory(permissionFs{Fs: mem, denied: zyppHistoryLog})
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrForbidden)
	assert.ErrorIs(t, err, iofs.ErrPermission)

	// the history is read through readRpmInstallHistory
	_, _, err = readRpmInstallHistory(permissionFs{Fs: mem, denied: zyppHistoryLog})
	assert.ErrorIs(t, err, llx.ErrForbidden)

	// Synthetic: a system that never ran zypper has no log; no target showed
	// an error for it.
	got, _, err = readZyppHistory(afero.NewMemMapFs())
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestReadYumDB(t *testing.T) {
	fs := afero.NewMemMapFs()
	root := path.Join(rpmFixtures, "yumdb")
	require.NoError(t, filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		return afero.WriteFile(fs, path.Join(yumDBDir, filepath.ToSlash(rel)), data, 0o644)
	}))
	got := readYumDB(fs)
	assert.Equal(t, "amzn2extra-epel", got[rpmKey("epel-release", "7-11", "noarch")])
	assert.Equal(t, "nginx-stable", got[rpmKey("nginx", "1.30.3-1.amzn2.ngx", "aarch64")])
	assert.Equal(t, "/evlocal-1.0-1.noarch", got[rpmKey("evlocal", "1.0-1", "noarch")])

	_, ok := yumDBEntryKey("nodash")
	assert.False(t, ok)
}

func TestParseRepoFile(t *testing.T) {
	data, err := os.ReadFile(path.Join(rpmFixtures, "repos", "docker-ce.repo"))
	require.NoError(t, err)
	got := parseRepoFile(data)
	// the fixture is the repository file Docker publishes for CentOS
	assert.Equal(t, "https://download.docker.com/linux/centos/$releasever/$basearch/stable", got["docker-ce-stable"])

	data, err = os.ReadFile(path.Join(rpmFixtures, "repos", "epel.repo"))
	require.NoError(t, err)
	got = parseRepoFile(data)
	// EPEL ships a metalink, whose query string is dropped
	assert.Equal(t, "https://mirrors.fedoraproject.org/metalink", got["epel"])

	got = parseRepoFile([]byte("[private]\nbaseurl=https://user:secret@repo.example/el9/ https://mirror.example/el9/\n"))
	assert.Equal(t, "https://repo.example/el9", got["private"])
}

func TestParseRpmRemoteHeaders(t *testing.T) {
	// rpm -qa with rpmRemoteQuery on almalinux:9 and amazonlinux:2 (rpm 4.11)
	out := "tree\t(none)\t1.8.0\t10.el9\taarch64\tRSA/SHA256, Wed Mar  9 21:18:07 2022, Key ID d36cb86cb86b3716\t(none)\tRSA/SHA256, Wed Mar  9 21:18:07 2022, Key ID d36cb86cb86b3716\t(none)\n" +
		"docker-ce-cli\t1\t29.8.2\t1.el9\taarch64\tRSA/SHA512, Fri Oct  2 10:00:00 2026, Key ID c52feb6b621e9f35\t(none)\t(none)\t(none)\n" +
		"acme-agent\t(none)\t1.2.3\t1\tnoarch\t(none)\t(none)\t(none)\t(none)\n" +
		"broken line\n"
	got := parseRpmRemoteHeaders(out)
	require.Len(t, got, 3)
	assert.Equal(t, rpmKey("tree", "1.8.0-10.el9", "aarch64"), got[0].key())
	assert.Equal(t, []string{"D36CB86CB86B3716", "D36CB86CB86B3716"}, got[0].issuers)
	assert.Equal(t, rpmKey("docker-ce-cli", "1:29.8.2-1.el9", "aarch64"), got[1].key())
	assert.Empty(t, got[2].issuers)

	assert.Equal(t, "", pgpsigKeyID("(none)"))
	assert.Equal(t, "70AF9E8139DB7C82", pgpsigKeyID("RSA/SHA256, Fri Oct 20 08:56:52 2023, Key ID 70af9e8139db7c82"))
}

func TestParseRpmFileLists(t *testing.T) {
	out := "#almalinux-gpg-keys\n/etc/pki/rpm-gpg\n/etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-9\npackage almalinux-release is not installed\n"
	assert.Equal(t, map[string][]string{"almalinux-gpg-keys": {"/etc/pki/rpm-gpg", "/etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-9"}}, parseRpmFileLists(out))
}

func TestSignedByShortID(t *testing.T) {
	keys := openPGPKeys{"D36CB86CB86B3716": nil}
	assert.True(t, keys.signedBy([]string{"B86B3716"}), "older rpm prints the 8-digit ID")
	assert.False(t, keys.signedBy([]string{"0000AAAA"}))
}

func TestParseRpmHistoryRemote(t *testing.T) {
	// what rpmHistoryRemoteCmd printed on almalinux:9 (dnf4), opensuse/leap:15.6
	// (zypper) and amazonlinux:2 (yumdb)
	out := "bash\t0\t5.1.8\t9.el9\taarch64\tbaseos\n" +
		"docker-ce-cli\t1\t29.8.2\t1.el9\taarch64\tdocker-ce-stable\n" +
		"evlocal\t0\t1.0\t1\tnoarch\t@commandline\n" +
		"file\t\t5.32-7.14.1\t\taarch64\trepo-oss\n" +
		"#b2aa0c78f7066a3ab74c9529ef32ba685877fb9a-epel-release-7-11-noarch\tamzn2extra-epel\n" +
		"garbage\n"
	got := parseRpmHistoryRemote(out)
	assert.Equal(t, "baseos", got[rpmKey("bash", "5.1.8-9.el9", "aarch64")])
	assert.Equal(t, "docker-ce-stable", got[rpmKey("docker-ce-cli", "1:29.8.2-1.el9", "aarch64")])
	assert.Equal(t, "@commandline", got[rpmKey("evlocal", "1.0-1", "noarch")])
	assert.Equal(t, "repo-oss", got[rpmKey("file", "5.32-7.14.1", "aarch64")])
	assert.Equal(t, "amzn2extra-epel", got[rpmKey("epel-release", "7-11", "noarch")])
	assert.Len(t, got, 5)
}

// zyppInstallLines are the install lines zypper logged for the SUSE fixtures,
// copied from /var/log/zypp/history of the containers the headers come from.
// The repository alias is the one the container's zypper ar gave it: bp for
// the openSUSE:Backports repository of the release, fishobs for the OBS project
// shells:fish:release:4.
const zyppInstallLines = `2026-12-23 16:26:49|install|icinga2-bin|2.13.6-bp156.3.56|aarch64|root@2a31bb4b0e51|bp|e1bff0bb9067fa57d6340aa0f6d588a3e89edafa79e4ad32658ee5ea73dd21c2|
2026-12-23 16:26:56|install|icinga2-bin|2.13.10-bp157.2.57|aarch64|root@08b8bc0c1250|bp|5fd2973b015cc2255b83f781f78ab1e71d7ae48b59d52ff98d5c56ba4df846f3|
2026-12-23 16:27:05|install|icinga2-bin|2.14.2-bp160.1.9|aarch64|root@08e8d1d7f07a|bp|68b0ec23c6665d84abcea80ccd0b7a1856ababb5cad245211ca2e29e0c5734464e1c117c33b71e0180801e864ce5c3f9842237247212689db804f424cfe3e89a|
2026-12-23 16:30:35|install|fish|4.10.0-lp156.1.1|aarch64|root@a95945f1c142|fishobs|ca79285eb75dbcb505155536496ab4eacd0f9da463ea7360f75fd4d4165d746c|
`

// suseKeys reads the keys a SUSE key package installed, the way a scan does.
func suseKeys(t *testing.T, distro, keyPkgFile, platform string) openPGPKeys {
	t.Helper()
	kp := readHeader(t, keyPkgFile)
	fs := keyFS(t, kp, distro)
	keys, known := rpmOSKeys(newLocalSourceFiles(fs), []rpmHeader{kp}, rpmOSKeyPackages[platform])
	require.True(t, known)
	return keys
}

func suseSource(t *testing.T, file string, keys openPGPKeys) Source {
	t.Helper()
	h := readHeader(t, file)
	parts := strings.Split(h.key(), "\x00")
	history := parseZyppHistory([]byte(zyppInstallLines))
	repoURLs := map[string]string{}
	p := Package{Name: h.name, Version: parts[1], Arch: h.arch, Format: RpmPkgFormat}
	return rpmSource(&p, &h, keys, true, history, false, nil, repoURLs)
}

// Package Hub for SLES is openSUSE:Backports. SUSE does not maintain it and
// publishes no SLES advisories for it, so on SLES its packages stay what their
// signature says: not signed by a key of suse-build-key, a vendor repository's.
// On Leap, whose openSUSE-build-key installs the Backports keys and which
// ships and patches them, the same binary is the operating system's.
//
// Headers: icinga2-bin from openSUSE:Backports:SLE-15-SP6, SLE-15-SP7 and
// SLE-16.0 installed in registry.suse.com/bci/bci-base:15.6, 15.7 and 16.0,
// and fish from the OBS project shells:fish:release:4 in 15.6. Keys: the
// key files of suse-build-key there, and of openSUSE-build-key in
// opensuse/leap:15.6 and opensuse/leap:16.0.
func TestRpmSourceBackports(t *testing.T) {
	backports := []string{"sles156/icinga2-bin.hdr", "sles157/icinga2-bin.hdr", "sles160/icinga2-bin.hdr"}
	issuers := map[string]string{
		"sles156/icinga2-bin.hdr": "8A49EB0325DB7AE0",
		"sles157/icinga2-bin.hdr": "8A49EB0325DB7AE0",
		"sles160/icinga2-bin.hdr": "488C583D287A0027",
	}

	t.Run("on SLES the Backports packages are a vendor repository's", func(t *testing.T) {
		for distro, keyPkg := range map[string]string{"sles156": "sles156/suse-build-key.hdr", "sles160": "sles160/suse-build-key.hdr"} {
			keys := suseKeys(t, distro, keyPkg, "sles")
			for _, f := range backports {
				h := readHeader(t, f)
				assert.Equal(t, []string{issuers[f], issuers[f]}, h.issuers)
				assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelVendorRepository, Name: "bp"}, suseSource(t, f, keys), "%s on %s", f, distro)
			}
		}
	})

	t.Run("a package of an OBS project is a vendor repository's too", func(t *testing.T) {
		keys := suseKeys(t, "sles156", "sles156/suse-build-key.hdr", "sles")
		h := readHeader(t, "sles156/fish.hdr")
		assert.Equal(t, []string{"2CE2AC08D880C8E4", "2CE2AC08D880C8E4"}, h.issuers, "shells:fish signs with its own project key")
		assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelVendorRepository, Name: "fishobs"}, suseSource(t, "sles156/fish.hdr", keys))
	})

	t.Run("a SUSE-signed package stays the operating system's", func(t *testing.T) {
		keys := suseKeys(t, "sles156", "sles156/suse-build-key.hdr", "sles")
		assert.True(t, keys.signedBy(readHeader(t, "sles156/libz1.hdr").issuers))
	})

	t.Run("on Leap the same packages are the operating system's", func(t *testing.T) {
		keys := openPGPKeys{}
		for _, f := range []string{"leap156-gpg-pubkey-25db7ae0-645bae34.asc", "leap156-gpg-pubkey-65176565-61a0ee8f.asc", "leap160-gpg-pubkey-287a0027-682477e3.asc"} {
			data, err := os.ReadFile(path.Join(rpmFixtures, "keys", f))
			require.NoError(t, err)
			keys.addKeyring(data)
		}
		for _, f := range backports {
			assert.True(t, keys.signedBy(readHeader(t, f).issuers), f)
			assert.Equal(t, Source{OSProvided: osProvided(true), Channel: ChannelOS, Name: "bp"}, suseSource(t, f, keys), f)
		}
		assert.False(t, keys.signedBy(readHeader(t, "sles156/fish.hdr").issuers))
	})
}

// SUSE Linux Micro and openSUSE Leap Micro had no key package entry, so every
// package was unknown. Headers and key files: the toolbox images
// registry.suse.com/suse/sl-micro/6.0/toolbox and
// registry.opensuse.org/opensuse/leap-micro/6.0/toolbox.
func TestRpmSourceMicro(t *testing.T) {
	tests := []struct {
		platform, distro, keyPkg, pkg string
	}{
		{"suse-microos", "micro60", "micro60/suse-build-key.hdr", "micro60/fillup.hdr"},
		{"opensuse-leap-micro", "leapmicro60", "leapmicro60/openSUSE-build-key.hdr", "leapmicro60/fillup.hdr"},
	}
	for _, tc := range tests {
		t.Run(tc.platform, func(t *testing.T) {
			require.NotEmpty(t, rpmOSKeyPackages[tc.platform])
			keys := suseKeys(t, tc.distro, tc.keyPkg, tc.platform)
			assert.Equal(t, Source{OSProvided: osProvided(true), Channel: ChannelOS}, suseSource(t, tc.pkg, keys))
			// a package of a repository nobody installed a key for is not
			assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelVendorRepository, Name: "fishobs"}, suseSource(t, "sles156/fish.hdr", keys))
		})
	}

	// the key package of one family does not make the other's keys trusted
	assert.NotContains(t, rpmOSKeyPackages["suse-microos"], "openSUSE-build-key")
	assert.NotContains(t, rpmOSKeyPackages["opensuse-leap-micro"], "suse-build-key")
}

func TestParseRpmHistoryRemoteZypper(t *testing.T) {
	// what rpmHistoryRemoteCmd prints on a host with zypper: the log's lines
	got := parseRpmHistoryRemote(zyppInstallLines + "2026-12-23 16:26:48|command|root@2a31bb4b0e51|'zypper' '-n' 'in' 'icinga2-bin'|\n")
	assert.Equal(t, "bp", got[rpmKey("icinga2-bin", "2.13.6-bp156.3.56", "aarch64")])
	assert.Equal(t, "fishobs", got[rpmKey("fish", "4.10.0-lp156.1.1", "aarch64")])
	assert.Len(t, got, 4)
}

// shellConn runs rpmHistoryRemoteCmd in a shell whose PATH holds only the
// named directory. The paths of a real host are the command's; they are
// pointed at a temp dir.
type shellConn struct {
	fsConnection
	path, dir string
	shell     string // /bin/sh when empty
}

func (c *shellConn) RunCommand(command string) (*shared.Command, error) {
	for _, p := range []string{"/usr/lib/sysimage/libdnf5/transaction_history.sqlite", "/var/lib/dnf/history.sqlite", "/var/lib/yum/yumdb"} {
		command = strings.ReplaceAll(command, p, filepath.Join(c.dir, "none", p))
	}
	command = strings.ReplaceAll(command, zyppHistoryLog, filepath.Join(c.dir, "history"))
	shell := c.shell
	if shell == "" {
		shell = "/bin/sh"
	}
	cmd := exec.Command(shell, "-c", command)
	cmd.Env = []string{"PATH=" + c.path}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	status := 0
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return nil, err
		}
		status = exit.ExitCode()
	}
	return &shared.Command{Command: command, Stdout: &stdout, Stderr: &bytes.Buffer{}, ExitStatus: status}, nil
}

// bci-base ships without awk, and the history command used to pipe zypper's
// log into it: over SSH the output was empty with exit status 0, which read as
// a history of a host that installed nothing from a repository, so every
// package that is not the operating system's became "direct". The command
// runs here in a shell without awk against a zypper log of the SUSE fixtures.
func TestRpmHistoryRemoteWithoutAwk(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "history")
	require.NoError(t, os.WriteFile(log, []byte(zyppInstallLines), 0o644))

	// a PATH with grep and nothing else, so no awk, whatever the test host has
	grep, err := exec.LookPath("grep")
	require.NoError(t, err)
	bin := filepath.Join(dir, "bin")
	require.NoError(t, os.Mkdir(bin, 0o755))
	require.NoError(t, os.Symlink(grep, filepath.Join(bin, "grep")))
	empty := filepath.Join(dir, "empty")
	require.NoError(t, os.Mkdir(empty, 0o755))

	t.Run("grep alone reads the history", func(t *testing.T) {
		got := readRpmInstallHistoryRemote(&shellConn{path: bin, dir: dir})
		require.NotNil(t, got)
		assert.Equal(t, "bp", got[rpmKey("icinga2-bin", "2.13.6-bp156.3.56", "aarch64")])
		assert.Equal(t, "fishobs", got[rpmKey("fish", "4.10.0-lp156.1.1", "aarch64")])
	})

	t.Run("a host that cannot run the filter falls back to the files", func(t *testing.T) {
		assert.Nil(t, readRpmInstallHistoryRemote(&shellConn{path: empty, dir: dir}), "nil means the caller reads the history files")
	})

	t.Run("a log with no install lines is a history without installs", func(t *testing.T) {
		require.NoError(t, os.WriteFile(log, []byte("2026-12-23 16:26:48|command|root@host|'zypper' 'ref'|\n"), 0o644))
		got := readRpmInstallHistoryRemote(&shellConn{path: bin, dir: dir})
		assert.NotNil(t, got)
		assert.Empty(t, got)
	})
}

// The install lines are real ones of the SUSE fixtures. logrotate (dateext,
// compress, nocreate) moves older lines into history-YYYYMMDD.xz or .gz, so a
// package installed before the rotation has its line only there.
const (
	zyppRotatedOld = "2026-10-05 20:26:52|install|file|5.32-7.14.1|aarch64||repo-oss|63c9cea30b63dd445c27f67a3e95dd81158af360fdb26934e53ea4f7f5828100548f47f616cd3d342e1cf07\n"
	zyppRotatedNew = "2026-11-05 20:26:52|install|file|5.32-7.14.1|aarch64||repo-sle-update|63c9cea30b63dd445c27f67a3e95dd81158af360fdb26934e53ea4f7f5828100548f47f616cd3d342e1cf07\n"
)

func xzBytes(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := xz.NewWriter(&b)
	require.NoError(t, err)
	_, err = w.Write([]byte(s))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return b.Bytes()
}

func gzipBytes(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, err := w.Write([]byte(s))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return b.Bytes()
}

func TestReadZyppHistoryRotated(t *testing.T) {
	key := rpmKey("file", "5.32-7.14.1", "aarch64")
	dir := path.Dir(zyppHistoryLog)

	t.Run("the live log does not exist right after a rotation", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mem, dir+"/history-20261101.xz", xzBytes(t, zyppRotatedOld), 0o640))
		got, _, err := readRpmInstallHistory(mem)
		require.NoError(t, err)
		assert.Equal(t, "repo-oss", got[key])
	})

	t.Run("the newest entry wins, whatever the compression", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mem, dir+"/history-20261001.gz", gzipBytes(t, zyppRotatedOld), 0o640))
		require.NoError(t, afero.WriteFile(mem, dir+"/history-20261101", []byte(zyppRotatedNew), 0o640))
		require.NoError(t, afero.WriteFile(mem, dir+"/history-20261201.xz", xzBytes(t, "2026-12-01 10:00:00|install|zfs|2.4.4-lp161.3.3|x86_64||repo-a|x|\n"), 0o640))
		got, _, err := readZyppHistory(mem)
		require.NoError(t, err)
		assert.Equal(t, "repo-sle-update", got[key])
		assert.Equal(t, "repo-a", got[rpmKey("zfs", "2.4.4-lp161.3.3", "x86_64")])

		// the live log is newer than every copy
		require.NoError(t, afero.WriteFile(mem, zyppHistoryLog, []byte(strings.Replace(zyppRotatedNew, "repo-sle-update", "repo-live", 1)), 0o640))
		got, _, err = readZyppHistory(mem)
		require.NoError(t, err)
		assert.Equal(t, "repo-live", got[key])
	})

	t.Run("a damaged copy is skipped, and the history is partial", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mem, dir+"/history-20261001.xz", []byte("not xz"), 0o640))
		require.NoError(t, afero.WriteFile(mem, zyppHistoryLog, []byte(zyppRotatedNew), 0o640))
		got, partial, err := readZyppHistory(mem)
		require.NoError(t, err)
		assert.True(t, partial)
		assert.Equal(t, "repo-sle-update", got[key], "what was read is kept")
	})

	t.Run("no history at all is nil, an empty one is not", func(t *testing.T) {
		got, _, err := readRpmInstallHistory(afero.NewMemMapFs())
		require.NoError(t, err)
		assert.Nil(t, got)

		mem := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mem, zyppHistoryLog, []byte("2026-12-23 16:26:48|command|root@host|'zypper' 'ref'|\n"), 0o640))
		got, _, err = readRpmInstallHistory(mem)
		require.NoError(t, err)
		assert.NotNil(t, got)
		assert.Empty(t, got)
	})
}

// The rotated copies are read over SSH too, by the host's own xz and gzip. A
// copy the host cannot decompress makes the command exit 3, so the caller reads
// the files, with Go's decompressors.
func TestRpmHistoryRemoteRotated(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	key := rpmKey("file", "5.32-7.14.1", "aarch64")
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	require.NoError(t, os.Mkdir(bin, 0o755))
	link := func(name string) {
		p, err := exec.LookPath(name)
		require.NoError(t, err)
		require.NoError(t, os.Symlink(p, filepath.Join(bin, name)))
	}
	link("grep")
	link("gzip")
	// no live log, as right after a rotation; the older copy is gzip, the
	// newer one plain
	require.NoError(t, os.WriteFile(filepath.Join(dir, "history-20261001.gz"), gzipBytes(t, zyppRotatedOld), 0o644))

	got := readRpmInstallHistoryRemote(&shellConn{path: bin, dir: dir})
	require.NotNil(t, got)
	assert.Equal(t, "repo-oss", got[key])

	require.NoError(t, os.WriteFile(filepath.Join(dir, "history-20261101"), []byte(zyppRotatedNew), 0o644))
	got = readRpmInstallHistoryRemote(&shellConn{path: bin, dir: dir})
	assert.Equal(t, "repo-sle-update", got[key])

	// an xz copy and no xz on the host: the caller reads the files
	require.NoError(t, os.WriteFile(filepath.Join(dir, "history-20261201.xz"), xzBytes(t, zyppRotatedOld), 0o644))
	assert.Nil(t, readRpmInstallHistoryRemote(&shellConn{path: bin, dir: dir}))
}

// A history that is read in part must not say "installed from a file" for the
// packages it does not name: a wrong direct is a false claim, unknown is not.
func TestReadZyppHistoryPartial(t *testing.T) {
	key := rpmKey("file", "5.32-7.14.1", "aarch64")
	dir := path.Dir(zyppHistoryLog)
	write := func(t *testing.T, files map[string][]byte) afero.Fs {
		mem := afero.NewMemMapFs()
		for name, data := range files {
			require.NoError(t, afero.WriteFile(mem, dir+"/"+name, data, 0o640))
		}
		return mem
	}

	t.Run("a complete history is not partial", func(t *testing.T) {
		mem := write(t, map[string][]byte{"history-20261001.gz": gzipBytes(t, zyppRotatedOld), "history": []byte(zyppRotatedNew)})
		got, partial, err := readRpmInstallHistory(mem)
		require.NoError(t, err)
		assert.False(t, partial)
		assert.Equal(t, "repo-sle-update", got[key])
	})

	t.Run("a copy with another compression is partial", func(t *testing.T) {
		for _, name := range []string{"history-20261001.zst", "history-20261001.bz2", "history-20261001.xz.1"} {
			mem := write(t, map[string][]byte{name: []byte("compressed"), "history": []byte(zyppRotatedNew)})
			got, partial, err := readRpmInstallHistory(mem)
			require.NoError(t, err, name)
			assert.True(t, partial, name)
			assert.Equal(t, "repo-sle-update", got[key], name)
		}
		// no live log either: still a history, an unreadable one
		got, partial, err := readRpmInstallHistory(write(t, map[string][]byte{"history-20261001.zst": []byte("x")}))
		require.NoError(t, err)
		assert.True(t, partial)
		assert.NotNil(t, got)
	})

	t.Run("a copy that is cut off keeps the lines before the cut", func(t *testing.T) {
		gz := gzipBytes(t, zyppRotatedOld+strings.Repeat("x", 4096))
		mem := write(t, map[string][]byte{"history-20261001.gz": gz[:len(gz)-12]})
		got, partial, err := readRpmInstallHistory(mem)
		require.NoError(t, err)
		assert.True(t, partial)
		assert.Equal(t, "repo-oss", got[key])
	})

	t.Run("a copy that may not be read is the same error as the live log", func(t *testing.T) {
		mem := write(t, map[string][]byte{"history-20261001.gz": gzipBytes(t, zyppRotatedOld), "history": []byte(zyppRotatedNew)})
		_, _, err := readRpmInstallHistory(permissionFs{Fs: mem, denied: dir + "/history-20261001.gz"})
		require.Error(t, err)
		assert.ErrorIs(t, err, llx.ErrForbidden)
		assert.ErrorIs(t, err, iofs.ErrPermission)
	})

	t.Run("sources of a partial history", func(t *testing.T) {
		kp := readHeader(t, "alma9/almalinux-gpg-keys.hdr")
		keys, known := rpmOSKeys(newLocalSourceFiles(keyFS(t, kp, "alma9")), []rpmHeader{kp}, []string{"almalinux-gpg-keys"})
		require.True(t, known)
		run := func(file string, hist map[string]string, partial bool) Source {
			h := readHeader(t, file)
			parts := strings.Split(h.key(), "\x00")
			p := Package{Name: h.name, Version: parts[1], Arch: h.arch, Format: RpmPkgFormat}
			return rpmSource(&p, &h, keys, known, hist, partial, nil, nil)
		}
		named := map[string]string{rpmKey("docker-ce-cli", "1:29.8.2-1.el9", "aarch64"): "docker-ce-stable"}
		// the line that was read keeps its repository
		assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelVendorRepository, Name: "docker-ce-stable"}, run("alma9/docker-ce-cli.hdr", named, true))
		// no line, and part of the history is missing: not "direct"
		assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelUnknown}, run("alma9/docker-ce-cli.hdr", map[string]string{}, true))
		assert.Equal(t, Source{OSProvided: osProvided(false), Channel: ChannelDirect}, run("alma9/docker-ce-cli.hdr", map[string]string{}, false))
	})
}

// libzypp writes a remove as "remove " (the action padded to seven characters)
// with name, edition and architecture, and no repository. The remove lines are
// copied from zypp/tests/parser/HistoryLogReader_test.dat in
// github.com/openSUSE/libzypp, whose HistoryLog::remove writes them; the
// install line is that file's, the installs of the SUSE fixtures are the
// same format.
const (
	zyppRemoveInstall = "2010-06-01 16:09:50|install|xchat-python|2.8.6-43.13|x86_64||repo-oss|7823612d9ca3de086c2cd4dca936f6a3f3e9313d|\n"
	zyppRemoveLine    = "2010-06-01 16:11:17|remove |xchat-python|2.8.6-43.13|x86_64|2848:y2base|\n"
)

// foo-1.0 was installed from a vendor repository, removed with zypper, then
// installed again with rpm -i, which leaves no zypper line: reading the first
// install makes the package look as if it still came from that repository.
func TestZyppHistoryRemove(t *testing.T) {
	key := rpmKey("xchat-python", "2.8.6-43.13", "x86_64")
	reinstall := "2010-07-01 10:00:00|install|xchat-python|2.8.6-43.13|x86_64||repo-new|abc|\n"

	assert.Equal(t, "repo-oss", parseZyppHistory([]byte(zyppRemoveInstall))[key])
	assert.NotContains(t, parseZyppHistory([]byte(zyppRemoveInstall+zyppRemoveLine)), key)
	assert.Equal(t, "repo-new", parseZyppHistory([]byte(zyppRemoveInstall + zyppRemoveLine + reinstall))[key], "an install after the removal counts")
	assert.Equal(t, "repo-oss", parseZyppHistory([]byte(zyppRemoveLine + zyppRemoveInstall))[key], "file order is time order")

	// another version of the package is not removed
	other := "2010-06-02 10:00:00|remove |xchat-python|2.8.6-43.14|x86_64|root@h|\n"
	assert.Equal(t, "repo-oss", parseZyppHistory([]byte(zyppRemoveInstall + other))[key])

	t.Run("over ssh", func(t *testing.T) {
		got := parseRpmHistoryRemote(zyppRemoveInstall + zyppRemoveLine)
		assert.NotContains(t, got, key)
		assert.Equal(t, "repo-oss", parseRpmHistoryRemote(zyppRemoveInstall)[key])
	})

	t.Run("install in a copy, removal in the live log", func(t *testing.T) {
		dir := path.Dir(zyppHistoryLog)
		mem := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mem, dir+"/history-20100601.gz", gzipBytes(t, zyppRemoveInstall), 0o640))
		require.NoError(t, afero.WriteFile(mem, zyppHistoryLog, []byte(zyppRemoveLine), 0o640))
		got, partial, err := readZyppHistory(mem)
		require.NoError(t, err)
		assert.False(t, partial)
		assert.NotContains(t, got, key)
	})
}

func TestApplyZyppHistoryBounds(t *testing.T) {
	key := rpmKey("file", "5.32-7.14.1", "aarch64")

	t.Run("a line over the limit is skipped, the next one is read", func(t *testing.T) {
		hist := map[string]string{}
		long := "2026-10-05 20:26:52|install|big|1|x86_64||" + strings.Repeat("r", 3*zyppLineMax) + "|\n"
		ok, err := applyZyppHistory(strings.NewReader(long+zyppRotatedOld), hist)
		require.NoError(t, err)
		assert.False(t, ok, "a line was not read")
		assert.Len(t, hist, 1)
		assert.Equal(t, "repo-oss", hist[key])
	})

	t.Run("a gzip of newlines is bounded by the cap, not held in memory", func(t *testing.T) {
		if testing.Short() {
			t.Skip("compresses 64 MiB")
		}
		var b bytes.Buffer
		w, err := gzip.NewWriterLevel(&b, gzip.BestSpeed)
		require.NoError(t, err)
		chunk := bytes.Repeat([]byte("\n"), 1<<20)
		for range zyppLogMax/len(chunk) + 8 {
			_, err = w.Write(chunk)
			require.NoError(t, err)
		}
		require.NoError(t, w.Close())

		mem := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mem, path.Dir(zyppHistoryLog)+"/history-20261001.gz", b.Bytes(), 0o640))
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		got, partial, err := readZyppHistory(mem)
		runtime.ReadMemStats(&after)
		require.NoError(t, err)
		assert.True(t, partial, "cut off at the cap")
		assert.Empty(t, got)
		assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(16<<20), "streamed, not read whole")
	})
}

// historyShells are the shells the command is tried with: the host's sh, and
// dash, which is /bin/sh on Debian and has no pipefail before 0.5.12.
func historyShells(t *testing.T) []string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	shells := []string{"/bin/sh"}
	if _, err := os.Stat("/bin/dash"); err == nil {
		shells = append(shells, "/bin/dash")
	}
	return shells
}

// Every way the command could print less than the history holds ends in "could
// not answer" (nil), so the caller reads the files. A host where grep is
// missing or a copy is damaged used to exit 0 with partial output, which the
// caller read as a history naming nothing: every package direct.
func TestRpmHistoryRemoteFailuresAreNoAnswer(t *testing.T) {
	key := rpmKey("file", "5.32-7.14.1", "aarch64")
	for _, shell := range historyShells(t) {
		t.Run(shell, func(t *testing.T) {
			setup := func(t *testing.T, tools ...string) (dir, bin string) {
				dir = t.TempDir()
				bin = filepath.Join(dir, "bin")
				require.NoError(t, os.Mkdir(bin, 0o755))
				for _, name := range tools {
					p, err := exec.LookPath(name)
					require.NoError(t, err)
					require.NoError(t, os.Symlink(p, filepath.Join(bin, name)))
				}
				return dir, bin
			}
			read := func(dir, bin string) map[string]string {
				return readRpmInstallHistoryRemote(&shellConn{path: bin, dir: dir, shell: shell})
			}

			t.Run("a good gzip copy is read", func(t *testing.T) {
				dir, bin := setup(t, "grep", "gzip")
				require.NoError(t, os.WriteFile(filepath.Join(dir, "history-20261001.gz"), gzipBytes(t, zyppRotatedOld), 0o644))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "history"), []byte(zyppRemoveInstall+zyppRemoveLine), 0o644))
				got := read(dir, bin)
				require.NotNil(t, got)
				assert.Equal(t, "repo-oss", got[key])
				assert.NotContains(t, got, rpmKey("xchat-python", "2.8.6-43.13", "x86_64"), "remove lines are printed too")
			})

			t.Run("no grep", func(t *testing.T) {
				dir, bin := setup(t, "gzip")
				require.NoError(t, os.WriteFile(filepath.Join(dir, "history-20261001.gz"), gzipBytes(t, zyppRotatedOld), 0o644))
				assert.Nil(t, read(dir, bin))
			})

			t.Run("a corrupt gz copy", func(t *testing.T) {
				dir, bin := setup(t, "grep", "gzip")
				require.NoError(t, os.WriteFile(filepath.Join(dir, "history-20261001.gz"), []byte("not gzip at all"), 0o644))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "history"), []byte(zyppRotatedNew), 0o644))
				assert.Nil(t, read(dir, bin))
			})

			t.Run("a corrupt xz copy", func(t *testing.T) {
				if _, err := exec.LookPath("xz"); err != nil {
					t.Skip("no xz on the test host")
				}
				dir, bin := setup(t, "grep", "xz")
				require.NoError(t, os.WriteFile(filepath.Join(dir, "history-20261001.xz"), []byte("not xz at all"), 0o644))
				assert.Nil(t, read(dir, bin))
			})

			t.Run("a copy that exists and cannot be read", func(t *testing.T) {
				if os.Geteuid() == 0 {
					t.Skip("root reads every file")
				}
				dir, bin := setup(t, "grep", "gzip")
				p := filepath.Join(dir, "history-20261001.gz")
				require.NoError(t, os.WriteFile(p, gzipBytes(t, zyppRotatedOld), 0o644))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "history"), []byte(zyppRotatedNew), 0o644))
				require.NoError(t, os.Chmod(p, 0))
				assert.Nil(t, read(dir, bin))
			})

			t.Run("a live log that exists and cannot be read", func(t *testing.T) {
				if os.Geteuid() == 0 {
					t.Skip("root reads every file")
				}
				dir, bin := setup(t, "grep", "gzip")
				require.NoError(t, os.WriteFile(filepath.Join(dir, "history-20261001.gz"), gzipBytes(t, zyppRotatedOld), 0o644))
				live := filepath.Join(dir, "history")
				require.NoError(t, os.WriteFile(live, []byte(zyppRotatedNew), 0o644))
				require.NoError(t, os.Chmod(live, 0))
				assert.Nil(t, read(dir, bin))
			})

			t.Run("another suffix", func(t *testing.T) {
				for _, name := range []string{"history-20261001.zst", "history-20261001.bz2", "history-old"} {
					dir, bin := setup(t, "grep", "gzip")
					require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("compressed"), 0o644))
					require.NoError(t, os.WriteFile(filepath.Join(dir, "history"), []byte(zyppRotatedNew), 0o644))
					assert.Nil(t, read(dir, bin), name)
				}
			})
		})
	}
}

// outConn answers every command with a fixed output.
type outConn struct {
	fsConnection
	out string
}

func (c *outConn) RunCommand(string) (*shared.Command, error) {
	return &shared.Command{Stdout: bytes.NewBufferString(c.out), Stderr: &bytes.Buffer{}}, nil
}

func TestRpmHistoryRemoteOutputIsBounded(t *testing.T) {
	line := "2026-10-05 20:26:52|install|p|1|x86_64||repo|x|\n"
	got := readRpmInstallHistoryRemote(&outConn{out: line})
	assert.Equal(t, "repo", got[rpmKey("p", "1", "x86_64")])

	big := strings.Repeat(line, rpmHistoryRemoteMax/len(line)+2)
	assert.Nil(t, readRpmInstallHistoryRemote(&outConn{out: big}), "more than the cap is no answer")

	assert.Nil(t, readRpmInstallHistoryRemote(&outConn{out: line + rpmHistoryReadFailed + "\n"}), "the marker of a failed decompressor")
}
