// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/utils/syncx"
)

const secbootFixtureRoot = "testdata/secboot/host/files"

func secbootImagePath(name string) string {
	return filepath.Join(secbootFixtureRoot, "boot/efi/EFI/Linux", name)
}

// TestParseSecbootConfigAppliesDefaults is the decode test the resource stands
// on. secboot merges config.json over its own defaults, so a key the file omits
// is not unset: reporting the zero value would say this host compresses its
// initramfs with nothing and keeps no signing certificates.
func TestParseSecbootConfigAppliesDefaults(t *testing.T) {
	cfg, err := ParseSecbootConfig(strings.NewReader(`{"kernel-params": "root=LABEL=root rw audit=1"}`))
	require.NoError(t, err)

	assert.Equal(t, "root=LABEL=root rw audit=1", cfg.KernelParams)

	// Everything else falls back to the value the tool itself would use.
	assert.Equal(t, "/dev/disk/by-label/efi", cfg.EfiPartition)
	assert.Equal(t, "/boot/efi", cfg.EfiMountpoint)
	assert.Equal(t, "/boot/efi/EFI/Linux", cfg.EfiSubdir)
	assert.Equal(t, "/dev/disk/by-label/root", cfg.LuksPartition)
	assert.Equal(t, "lz4", cfg.InitramfsCompression)
	assert.Equal(t, "/etc/secboot", cfg.CertificateStorage)
	assert.Equal(t, "/etc/machine-id", cfg.MachineIdPath)
	assert.Equal(t, "/usr/lib/systemd/boot/efi/linuxx64.efi.stub", cfg.EfiStub)
	assert.Equal(t, "/usr/lib/fwupd/efi/fwupdx64.efi", cfg.FwupdBinary)
	assert.Equal(t, "auto", cfg.TpmDevice)
	assert.Equal(t, "7", cfg.TpmPcrs)
	assert.Empty(t, cfg.DkmsFiles)
	assert.Empty(t, cfg.DracutParams)
	assert.Empty(t, cfg.KernelPriority)
}

// TestParseSecbootConfigReadsEveryKey checks each struct tag against the name
// the tool actually uses. The keys are hyphenated and the fields are not, so a
// mistyped tag cannot be rescued by Go's case-insensitive field matching: the
// value would silently stay at its default, which is a plausible-looking wrong
// answer rather than an error.
func TestParseSecbootConfigReadsEveryKey(t *testing.T) {
	cfg, err := ParseSecbootConfig(strings.NewReader(`{
	  "efi-partition": "/dev/nvme0n1p1",
	  "efi-mountpoint": "/efi",
	  "efi-subdir": "/efi/EFI/Linux",
	  "luks-partition": "/dev/nvme0n1p2",
	  "kernel-params": "root=LABEL=root rw",
	  "initramfs-compression": "zstd",
	  "dkms-files": ["/usr/lib/modules/{version}/updates/dkms/*.ko"],
	  "certificate-storage": "/var/lib/secboot",
	  "dracut-params": ["--no-hostonly"],
	  "kernel-priority": ["linux-hardened", "linux"],
	  "machine-id": "/var/lib/dbus/machine-id",
	  "efi-stub": "/usr/lib/systemd/boot/efi/linuxaa64.efi.stub",
	  "fwupd-binary": "/usr/lib/fwupd/efi/fwupdaa64.efi",
	  "tpm-device": "/dev/tpmrm0",
	  "tpm-pcrs": "0+2+7"
	}`))
	require.NoError(t, err)

	assert.Equal(t, "/dev/nvme0n1p1", cfg.EfiPartition)
	assert.Equal(t, "/efi", cfg.EfiMountpoint)
	assert.Equal(t, "/efi/EFI/Linux", cfg.EfiSubdir)
	assert.Equal(t, "/dev/nvme0n1p2", cfg.LuksPartition)
	assert.Equal(t, "root=LABEL=root rw", cfg.KernelParams)
	assert.Equal(t, "zstd", cfg.InitramfsCompression)
	assert.Equal(t, []string{"/usr/lib/modules/{version}/updates/dkms/*.ko"}, cfg.DkmsFiles)
	assert.Equal(t, "/var/lib/secboot", cfg.CertificateStorage)
	assert.Equal(t, []string{"--no-hostonly"}, cfg.DracutParams)
	assert.Equal(t, []string{"linux-hardened", "linux"}, cfg.KernelPriority)
	assert.Equal(t, "/var/lib/dbus/machine-id", cfg.MachineIdPath)
	assert.Equal(t, "/usr/lib/systemd/boot/efi/linuxaa64.efi.stub", cfg.EfiStub)
	assert.Equal(t, "/usr/lib/fwupd/efi/fwupdaa64.efi", cfg.FwupdBinary)
	assert.Equal(t, "/dev/tpmrm0", cfg.TpmDevice)
	assert.Equal(t, "0+2+7", cfg.TpmPcrs)
}

func TestParseSecbootConfigEdgeCases(t *testing.T) {
	t.Run("an empty file is the defaults", func(t *testing.T) {
		cfg, err := ParseSecbootConfig(strings.NewReader("   \n"))
		require.NoError(t, err)
		assert.Equal(t, "lz4", cfg.InitramfsCompression)
	})

	t.Run("malformed json is an error", func(t *testing.T) {
		_, err := ParseSecbootConfig(strings.NewReader(`{"kernel-params": }`))
		assert.Error(t, err)
	})

	t.Run("a decode cannot write into the shared defaults", func(t *testing.T) {
		first, err := ParseSecbootConfig(strings.NewReader(`{"dkms-files": ["/a.ko"]}`))
		require.NoError(t, err)
		require.Equal(t, []string{"/a.ko"}, first.DkmsFiles)

		second, err := ParseSecbootConfig(strings.NewReader(`{}`))
		require.NoError(t, err)
		assert.Empty(t, second.DkmsFiles, "the second host inherited the first host's modules")
	})
}

// TestReadUnifiedKernelImage runs against images built by systemd's own ukify,
// not against hand-made files, so the section layout and padding are the ones a
// real build produces. See testdata/secboot/README.md for how they were made.
func TestReadUnifiedKernelImage(t *testing.T) {
	const luks = "rd.luks.name=8d0b7f2c-1111-2222-3333-444455556666=vault"

	tests := []struct {
		file    string
		cmdline string
		signed  bool
	}{
		{"linux-9f8e7d6c.efi", luks + " root=LABEL=root rw quiet audit=1", false},
		{"signed-9f8e7d6c.efi", luks + " root=LABEL=root rw quiet audit=1", true},
		{"stale-9f8e7d6c.efi", luks + " root=LABEL=root rw quiet", false},
	}

	for _, test := range tests {
		t.Run(test.file, func(t *testing.T) {
			f, err := os.Open(secbootImagePath(test.file))
			require.NoError(t, err)
			defer f.Close()

			img, err := ReadUnifiedKernelImage(f)
			require.NoError(t, err)

			assert.Equal(t, test.cmdline, img.Cmdline)
			assert.Equal(t, "6.19.14-108.fc42.aarch64", img.Kernel)
			assert.Equal(t, test.signed, img.Signed)

			// The command line is split the same way a boot entry's is, so a
			// check asserts on a parameter rather than matching text.
			assert.Equal(t, "LABEL=root", img.Parameters["root"])
			assert.Contains(t, img.Flags, "rw")
			assert.Contains(t, img.Flags, "quiet")
		})
	}

	t.Run("the signed and unsigned images differ only in the signature", func(t *testing.T) {
		// Both were built from the same inputs, so anything else that differs
		// would mean the signature changed what the image says it boots.
		plain, err := os.Open(secbootImagePath("linux-9f8e7d6c.efi"))
		require.NoError(t, err)
		defer plain.Close()
		signed, err := os.Open(secbootImagePath("signed-9f8e7d6c.efi"))
		require.NoError(t, err)
		defer signed.Close()

		a, err := ReadUnifiedKernelImage(plain)
		require.NoError(t, err)
		b, err := ReadUnifiedKernelImage(signed)
		require.NoError(t, err)

		assert.Equal(t, a.Cmdline, b.Cmdline)
		assert.Equal(t, a.Kernel, b.Kernel)
		assert.False(t, a.Signed)
		assert.True(t, b.Signed)
	})
}

// TestReadUnifiedKernelImageOnAPlainEfiBinary covers the file that shares the
// directory without being an image. secboot copies the firmware updater in
// beside the images, and a boot loader lives on the same partition; both are
// valid PE executables with no command line to report.
func TestReadUnifiedKernelImageOnAPlainEfiBinary(t *testing.T) {
	f, err := os.Open(secbootImagePath("fwupdaa64.efi"))
	require.NoError(t, err)
	defer f.Close()

	img, err := ReadUnifiedKernelImage(f)
	require.NoError(t, err, "a plain EFI binary parses as PE, it is simply not an image")
	assert.Empty(t, img.Cmdline, "a boot loader carries no kernel command line")
	assert.Empty(t, img.Kernel)
	assert.Empty(t, img.Parameters)
}

func TestReadUnifiedKernelImageOnSomethingElse(t *testing.T) {
	_, err := ReadUnifiedKernelImage(strings.NewReader("this is not an executable"))
	assert.Error(t, err)
}

// TestSecbootFixtureConfig reads the fixture's own config.json, so the decode
// is exercised against a file on disk rather than only against string literals.
func TestSecbootFixtureConfig(t *testing.T) {
	f, err := os.Open(filepath.Join(secbootFixtureRoot, "etc/secboot/config.json"))
	require.NoError(t, err)
	defer f.Close()

	cfg, err := ParseSecbootConfig(f)
	require.NoError(t, err)

	assert.Equal(t, "/boot/efi/EFI/Linux", cfg.EfiSubdir)
	assert.Equal(t, "root=LABEL=root rw quiet audit=1", cfg.KernelParams)
	assert.Equal(t, "zstd", cfg.InitramfsCompression)
	assert.Equal(t, "0+2+7", cfg.TpmPcrs)
	// Not in the file, so it has to come from the defaults.
	assert.Equal(t, "/etc/machine-id", cfg.MachineIdPath)
	assert.Equal(t, "auto", cfg.TpmDevice)
}

// noReadAtFs stands in for the connections that cannot read a file at an
// offset. A container image layer answers ReadAt with "not implemented yet"
// (connection/tar/file.go), and so do the command-backed filesystems used over
// SSH and WinRM when no file transfer is available.
type noReadAtFs struct{ afero.Fs }

type noReadAtFile struct{ afero.File }

func (f noReadAtFile) ReadAt(_ []byte, _ int64) (int, error) {
	return 0, errors.New("not implemented")
}

func (fs noReadAtFs) Open(name string) (afero.File, error) {
	f, err := fs.Fs.Open(name)
	if err != nil {
		return nil, err
	}
	return noReadAtFile{f}, nil
}

// TestSecbootImageReaderWithoutReadAt is the container-image and SSH-cat case.
// Reading sections out of an executable needs a reader that can seek, so
// without a fallback every image on those connections fails to parse and the
// host reports no images at all rather than the ones it has.
func TestSecbootImageReaderWithoutReadAt(t *testing.T) {
	const image = "/boot/efi/EFI/Linux/linux-9f8e7d6c.efi"
	base := afero.NewBasePathFs(afero.NewOsFs(), secbootFixtureRoot)

	read := func(t *testing.T, fs afero.Fs) UnifiedKernelImage {
		t.Helper()
		r, closer, err := secbootImageReader(fs, image)
		require.NoError(t, err)
		defer closer()
		img, err := ReadUnifiedKernelImage(r)
		require.NoError(t, err)
		return img
	}

	seekable := read(t, base)
	buffered := read(t, noReadAtFs{base})

	// The connection decides how the bytes are fetched, never what they say.
	assert.Equal(t, seekable.Cmdline, buffered.Cmdline)
	assert.Equal(t, seekable.Kernel, buffered.Kernel)
	assert.Equal(t, seekable.Signed, buffered.Signed)
	assert.Equal(t, "1", buffered.Parameters["audit"])
	assert.NotEmpty(t, buffered.Cmdline, "the image was not read at all")
}

// A config.json that exists but cannot be read is refused, not absent: the
// defaults would describe a configuration the host does not have.
func TestReadSecbootConfigRefused(t *testing.T) {
	mem := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mem, "/etc/secboot/config.json", []byte(`{"kernel-params": "audit=1"}`), 0o600))
	refused := &bootDirDeniedFs{Fs: mem, dirs: []string{"/etc/secboot/config.json"}}

	t.Run("structured errors", func(t *testing.T) {
		withStructuredErrors(t, true)
		_, err := readSecbootConfig(refused, "/etc/secboot/config.json")
		assert.ErrorIs(t, err, llx.ErrForbidden)
	})

	t.Run("v13 behavior", func(t *testing.T) {
		withStructuredErrors(t, false)
		cfg, err := readSecbootConfig(refused, "/etc/secboot/config.json")
		require.NoError(t, err)
		assert.Equal(t, secbootDefaults.KernelParams, cfg.KernelParams)
	})

	t.Run("absent", func(t *testing.T) {
		withStructuredErrors(t, true)
		cfg, err := readSecbootConfig(afero.NewMemMapFs(), "/etc/secboot/config.json")
		require.NoError(t, err)
		assert.Equal(t, secbootDefaults.KernelParams, cfg.KernelParams)
	})

	t.Run("readable", func(t *testing.T) {
		withStructuredErrors(t, true)
		cfg, err := readSecbootConfig(mem, "/etc/secboot/config.json")
		require.NoError(t, err)
		assert.Equal(t, "audit=1", cfg.KernelParams)
	})
}

// /proc/self/mountinfo of a stock Amazon Linux 2023 host, whose fstab mounts
// the EFI system partition at /boot/efi with x-systemd.automount. Until
// something looks inside, /boot/efi is only the autofs placeholder.
const al2023MountinfoUntriggered = `68 1 259:4 / / rw,noatime shared:1 - xfs /dev/nvme0n1p1 rw,seclabel,attr2,inode64,logbufs=8,logbsize=32k,sunit=1024,swidth=1024,noquota
36 23 0:31 / /proc/sys/fs/binfmt_misc rw,relatime shared:14 - autofs systemd-1 rw,fd=33,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=1736
43 68 0:38 / /boot/efi rw,relatime shared:24 - autofs systemd-1 rw,fd=49,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=2665
`

const al2023MountinfoTriggered = al2023MountinfoUntriggered +
	`225 43 259:6 / /boot/efi rw,noatime shared:92 - vfat /dev/nvme0n1p128 rw,fmask=0077,dmask=0077,codepage=437,iocharset=ascii,shortname=winnt,errors=remount-ro
`

// An EFI system partition mounted directly from fstab, with no automount.
const plainEspMountinfo = `68 1 259:4 / / rw,noatime shared:1 - xfs /dev/nvme0n1p1 rw,seclabel,attr2,inode64,logbufs=8,logbsize=32k,sunit=1024,swidth=1024,noquota
43 68 259:6 / /boot/efi rw,noatime shared:24 - vfat /dev/nvme0n1p128 rw,fmask=0077,dmask=0077,codepage=437,iocharset=ascii,shortname=winnt,errors=remount-ro
`

// secboot.config.images must not mount an automounted EFI system partition.
// Without a configuration there are no images to describe, so the default
// /boot/efi/EFI/Linux is not read at all; a configured directory under an
// automount nothing has triggered is not read either.
func TestSecbootImagesDir(t *testing.T) {
	for _, tc := range []struct {
		name      string
		config    string
		mountinfo string
		want      string
	}{
		{"no config, untriggered automount", "", al2023MountinfoUntriggered, ""},
		{"no config, mounted ESP", "", al2023MountinfoTriggered, ""},
		{"config on the ESP, untriggered automount", `{"efi-subdir": "/boot/efi/EFI/Linux"}`, al2023MountinfoUntriggered, ""},
		{"config on the ESP, mounted ESP", `{"efi-subdir": "/boot/efi/EFI/Linux"}`, al2023MountinfoTriggered, "/boot/efi/EFI/Linux"},
		{"config off the ESP, untriggered automount", `{"efi-subdir": "/srv/efi/Linux"}`, al2023MountinfoUntriggered, "/srv/efi/Linux"},
		{"config on the ESP, no automount", `{"efi-subdir": "/boot/efi/EFI/Linux"}`, plainEspMountinfo, "/boot/efi/EFI/Linux"},
		{"config, no mountinfo", `{"efi-subdir": "/boot/efi/EFI/Linux"}`, "", "/boot/efi/EFI/Linux"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mem := afero.NewMemMapFs()
			if tc.mountinfo != "" {
				require.NoError(t, afero.WriteFile(mem, "/proc/self/mountinfo", []byte(tc.mountinfo), 0o444))
			}
			dir := secbootDefaults.EfiSubdir
			if tc.config != "" {
				require.NoError(t, afero.WriteFile(mem, secbootDefaultConfigPath, []byte(tc.config), 0o644))
				cfg, err := ParseSecbootConfig(strings.NewReader(tc.config))
				require.NoError(t, err)
				dir = cfg.EfiSubdir
			}
			opened := []string{}
			fs := &recordingFs{Fs: mem, opened: &opened}

			assert.Equal(t, tc.want, secbootImagesDir(fs, secbootDefaultConfigPath, dir))
			for _, name := range opened {
				assert.False(t, strings.HasPrefix(name, "/boot/efi/"), "opened %s", name)
			}
		})
	}
}

// secboot is a Linux tool. On another platform its defaults would describe a
// configuration the host cannot have, so the settings are null, or not
// applicable with structured errors.
func TestSecbootConfigByPlatform(t *testing.T) {
	newConfig := func(t *testing.T, pf *inventory.Platform) *mqlSecbootConfig {
		t.Helper()
		conn, err := mock.New(0, &inventory.Asset{Platform: pf}, mock.WithData(&mock.TomlData{}))
		require.NoError(t, err)
		rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
		c := &mqlSecbootConfig{MqlRuntime: rt}
		c.Path = plugin.TValue[string]{Data: secbootDefaultConfigPath, State: plugin.StateIsSet}
		return c
	}

	// Measured: macOS 27.2 and 26.6.2, 2026-12-05: no /etc/secboot, and the
	// audit build reported the tool's defaults.
	macos := &inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}}
	t.Run("macos", func(t *testing.T) {
		withStructuredErrors(t, false)
		c := newConfig(t, macos)
		efiSubdir := c.GetEfiSubdir()
		require.NoError(t, efiSubdir.Error)
		assert.True(t, efiSubdir.IsNull())
		tpmPcrs := c.GetTpmPcrs()
		require.NoError(t, tpmPcrs.Error)
		assert.True(t, tpmPcrs.IsNull())
		images := c.GetImages()
		require.NoError(t, images.Error)
		assert.True(t, images.IsNull())
	})

	t.Run("macos with structured errors", func(t *testing.T) {
		withStructuredErrors(t, true)
		c := newConfig(t, macos)
		assert.ErrorIs(t, c.GetEfiSubdir().Error, llx.ErrNotApplicable)
		assert.ErrorIs(t, c.GetTpmPcrs().Error, llx.ErrNotApplicable)
		assert.ErrorIs(t, c.GetImages().Error, llx.ErrNotApplicable)
	})

	// Synthetic: a Linux host without secboot keeps reporting the defaults.
	t.Run("linux without a configuration", func(t *testing.T) {
		c := newConfig(t, &inventory.Platform{Name: "amazonlinux", Family: []string{"redhat", "linux", "unix", "os"}})
		efiSubdir := c.GetEfiSubdir()
		require.NoError(t, efiSubdir.Error)
		assert.Equal(t, secbootDefaults.EfiSubdir, efiSubdir.Data)
	})
}
