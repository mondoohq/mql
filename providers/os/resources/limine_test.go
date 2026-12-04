// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Measured: the limine.conf of the Alpine 3.24 x86_64 AWS cloud image. Rendered
// with envsubst in alpine:3.24 (limine 12.11.3-r0, gettext-envsubst) from
// scripts/setup.d/limine.conf of alpine-cloud-images at 1ad11c9 (2026-12-03),
// which install_limine in scripts/setup writes to /boot/limine/limine.conf,
// with the values configs/ sets for that image: bootloader_timeout 10, the
// virt kernel, the sd-mod, usb-storage, ext4 and ena modules, and the two
// console options.
const alpine324AwsLimineConf = `timeout: 10
serial: yes

/Alpine Linux
    protocol: linux
    path: boot():/vmlinuz-virt
    module_path: boot():/initramfs-virt
    cmdline: root=LABEL=/ modules=sd-mod,usb-storage,ext4,ena console=ttyS0,115200n8 console=ttyAMA0,115200n8
`

func TestParseLimineConfig_Alpine324(t *testing.T) {
	cfg, err := parseLimineConfig(alpine324AwsLimineConf)
	require.NoError(t, err)

	assert.Equal(t, map[string]string{"timeout": "10", "serial": "yes"}, cfg.Options)
	assert.Empty(t, cfg.Macros)
	require.Len(t, cfg.Entries, 1)

	e := cfg.Entries[0]
	assert.Equal(t, "Alpine Linux", e.Title)
	assert.Equal(t, "Alpine Linux", e.MenuPath)
	assert.False(t, e.Directory)
	assert.True(t, e.Bootable)
	assert.Equal(t, "linux", e.Protocol)
	assert.Equal(t, "boot():/vmlinuz-virt", e.Kernel)
	assert.Equal(t, []string{"boot():/initramfs-virt"}, e.Modules)
	assert.Equal(t, "root=LABEL=/ modules=sd-mod,usb-storage,ext4,ena console=ttyS0,115200n8 console=ttyAMA0,115200n8", e.Cmdline)
	assert.False(t, e.Hashed)

	params := ParseCmdlineValues(e.Cmdline)
	assert.Equal(t, []string{"ttyS0,115200n8", "ttyAMA0,115200n8"}, params["console"])

	// Unset options take Limine's defaults.
	_, set := cfg.Options["editor_enabled"]
	assert.True(t, limineEditorEnabled(cfg.Options["editor_enabled"], set))
	_, set = cfg.Options["hash_mismatch_panic"]
	assert.True(t, limineHashMismatchPanic(cfg.Options["hash_mismatch_panic"], set))
	_, set = cfg.Options["measured_boot"]
	assert.False(t, limineMeasuredBoot(cfg.Options["measured_boot"], set))
}

// Synthetic: nested directories, the + that expands one, and duplicate
// titles; no target showed this.
func TestParseLimineConfig_NestedEntries(t *testing.T) {
	cfg, err := parseLimineConfig(`timeout: 3
default_entry: Linux/Alpine#1

/+Linux
    comment: Installed kernels
//Alpine
    protocol: linux
    path: boot():/vmlinuz-lts
    cmdline: root=/dev/sda2 quiet
//Alpine
    protocol: linux
    path: boot():/vmlinuz-virt
    cmdline: root=/dev/sda2 audit=1
//Tools
///Memtest/x86
    protocol: efi
    path: boot():/EFI/memtest.efi
/Firmware
    protocol: efi_boot_entry
    entry: UEFI Shell
/Windows
    protocol: bios
    drive: 2
`)
	require.NoError(t, err)

	var paths []string
	for _, e := range cfg.Entries {
		paths = append(paths, e.MenuPath)
	}
	assert.Equal(t, []string{
		"Linux",
		"Linux/Alpine",
		"Linux/Alpine#1",
		"Linux/Tools",
		`Linux/Tools/Memtest\/x86`,
		"Firmware",
		"Windows",
	}, paths)

	linux := cfg.Entries[0]
	assert.Equal(t, "Linux", linux.Title)
	assert.True(t, linux.Directory)
	assert.False(t, linux.Bootable)
	assert.Equal(t, "Installed kernels", linux.Comment)

	second := cfg.Entries[2]
	assert.Equal(t, "Alpine", second.Title)
	assert.Equal(t, "root=/dev/sda2 audit=1", second.Cmdline)
	assert.Equal(t, cfg.Options["default_entry"], second.MenuPath)

	tools := cfg.Entries[3]
	assert.True(t, tools.Directory)

	memtest := cfg.Entries[4]
	assert.Equal(t, "Memtest/x86", memtest.Title)
	assert.True(t, memtest.Bootable)
	assert.Equal(t, "boot():/EFI/memtest.efi", memtest.Kernel)

	firmware := cfg.Entries[5]
	assert.False(t, firmware.Directory)
	assert.False(t, firmware.Bootable)
	assert.Equal(t, "UEFI Shell", firmware.Options["entry"])

	windows := cfg.Entries[6]
	assert.False(t, windows.Bootable)
}

// Synthetic: a sub-entry with no parent at the level above it, which Limine
// refuses to load; no target showed this.
func TestParseLimineConfig_ParentlessChild(t *testing.T) {
	_, err := parseLimineConfig("/Linux\n///Deep\n    protocol: linux\n")
	require.Error(t, err)
}

// Synthetic: macro definitions and references, including an undefined one,
// a built-in one and a definition after its use; no target showed this.
func TestParseLimineConfig_Macros(t *testing.T) {
	cfg, err := parseLimineConfig(`${ROOT}=root=UUID=1234
${KERNEL}=boot():/vmlinuz-old
timeout: 5

/Alpine ${ARCH}
    protocol: linux
    path: ${KERNEL}
    cmdline: ${ROOT} ${UNDEFINED}rw ${EXTRA}

${KERNEL}=boot():/vmlinuz-lts
${EXTRA}=lockdown=integrity
`)
	require.NoError(t, err)

	assert.Equal(t, map[string]string{
		"ROOT":   "root=UUID=1234",
		"KERNEL": "boot():/vmlinuz-lts",
		"EXTRA":  "lockdown=integrity",
	}, cfg.Macros)
	assert.Equal(t, map[string]string{"timeout": "5"}, cfg.Options)

	require.Len(t, cfg.Entries, 1)
	e := cfg.Entries[0]
	assert.Equal(t, "Alpine ${ARCH}", e.Title)
	assert.Equal(t, "boot():/vmlinuz-lts", e.Kernel)
	assert.Equal(t, "root=UUID=1234 rw lockdown=integrity", e.Cmdline)
}

// Synthetic: an unterminated macro reference, which Limine refuses to load;
// no target showed this.
func TestParseLimineConfig_MalformedMacro(t *testing.T) {
	_, err := parseLimineConfig("/Alpine\n    cmdline: ${ROOT\n")
	require.Error(t, err)
}

// Synthetic: comments, option names in mixed case, repeated options, CRLF
// line endings and options after the first entry; no target showed this.
func TestParseLimineConfig_CommentsAndOptions(t *testing.T) {
	cfg, err := parseLimineConfig(strings.ReplaceAll(`# timeout: 99
TimeOut: 2
timeout: 7
Editor_Enabled: no
hash_mismatch_panic: NO
measured_boot: yes

/Alpine
    # cmdline: single
    PROTOCOL: linux
    path: boot():/vmlinuz-virt
    module_path: boot():/initramfs-virt
    module_path: boot():/microcode.img
    KERNEL_CMDLINE: root=/dev/vda2
    cmdline: root=/dev/vda3
`, "\n", "\r\n"))
	require.NoError(t, err)

	assert.Equal(t, "2", cfg.Options["timeout"])
	assert.False(t, limineEditorEnabled(cfg.Options["editor_enabled"], true))
	assert.False(t, limineHashMismatchPanic(cfg.Options["hash_mismatch_panic"], true))
	assert.True(t, limineMeasuredBoot(cfg.Options["measured_boot"], true))
	assert.NotContains(t, cfg.Options, "protocol")

	e := cfg.Entries[0]
	assert.Equal(t, "linux", e.Protocol)
	assert.Equal(t, []string{"boot():/initramfs-virt", "boot():/microcode.img"}, e.Modules)
	assert.Equal(t, "boot():/initramfs-virt", e.Options["module_path"])
	// Limine reads kernel_cmdline before cmdline.
	assert.Equal(t, "root=/dev/vda2", e.Cmdline)
	assert.NotContains(t, e.Options, "#")
}

// Synthetic: how Limine reads the values of the boolean options it checks;
// no target showed this.
func TestLimineBooleanOptions(t *testing.T) {
	assert.True(t, limineEditorEnabled("", false))
	assert.True(t, limineEditorEnabled("yes", true))
	assert.False(t, limineEditorEnabled("Yes", true))
	assert.False(t, limineEditorEnabled("no", true))

	assert.True(t, limineHashMismatchPanic("", false))
	assert.True(t, limineHashMismatchPanic("yes", true))
	assert.False(t, limineHashMismatchPanic("No", true))

	assert.False(t, limineMeasuredBoot("", false))
	assert.False(t, limineMeasuredBoot("YES", true))
	assert.True(t, limineMeasuredBoot("yes", true))
}

// Synthetic: BLAKE2b hash suffixes on every file, on some, and malformed;
// no target showed this.
func TestParseLimineConfig_Hashes(t *testing.T) {
	hash := strings.Repeat("ab12", 32)
	cfg, err := parseLimineConfig(`/All hashed
    protocol: linux
    path: boot():/vmlinuz-virt#` + hash + `
    module_path: boot():/initramfs-virt#` + strings.ToUpper(hash) + `
/Module unhashed
    protocol: linux
    path: boot():/vmlinuz-virt#` + hash + `
    module_path: boot():/initramfs-virt
/DTB unhashed
    protocol: linux
    path: boot():/vmlinuz-virt#` + hash + `
    dtb_path: boot():/board.dtb
/Short hash
    protocol: linux
    path: boot():/vmlinuz-virt#abcdef
/No files
    protocol: efi_boot_entry
    entry: Firmware
`)
	require.NoError(t, err)
	require.Len(t, cfg.Entries, 5)

	assert.True(t, cfg.Entries[0].Hashed)
	assert.Equal(t, "boot():/vmlinuz-virt#"+hash, cfg.Entries[0].Kernel)
	assert.False(t, cfg.Entries[1].Hashed)
	assert.False(t, cfg.Entries[2].Hashed)
	assert.False(t, cfg.Entries[3].Hashed)
	assert.False(t, cfg.Entries[4].Hashed)
}

// Synthetic: a file with options and no entry; no target showed this.
func TestParseLimineConfig_NoEntries(t *testing.T) {
	cfg, err := parseLimineConfig("timeout: 0\n")
	require.NoError(t, err)
	assert.Equal(t, "0", cfg.Options["timeout"])
	assert.NotNil(t, cfg.Entries)
	assert.Empty(t, cfg.Entries)
}

func TestFindLimineConfig(t *testing.T) {
	// Measured: Alpine 3.24 cloud images mount the EFI system partition at
	// /boot and keep the file at /boot/limine/limine.conf (install_limine in
	// alpine-cloud-images scripts/setup, fstab.limine).
	t.Run("alpine esp at /boot", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mem, "/boot/limine/limine.conf", []byte(alpine324AwsLimineConf), 0o600))
		require.NoError(t, afero.WriteFile(mem, "/boot/EFI/BOOT/BOOTX64.EFI", []byte("x"), 0o600))

		p, err := findLimineConfig(mem)
		require.NoError(t, err)
		assert.Equal(t, "/boot/limine/limine.conf", p)
	})

	// Synthetic: the file beside the EFI binary is read before the one in
	// /boot/limine, as Limine reads it; no target showed this.
	t.Run("efi binary directory first", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mem, "/boot/efi/EFI/BOOT/limine.conf", []byte("timeout: 1\n"), 0o600))
		require.NoError(t, afero.WriteFile(mem, "/boot/limine/limine.conf", []byte("timeout: 2\n"), 0o600))

		p, err := findLimineConfig(mem)
		require.NoError(t, err)
		assert.Equal(t, "/boot/efi/EFI/BOOT/limine.conf", p)
	})

	// Synthetic: a host without Limine; no target showed this.
	t.Run("missing", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mem, "/boot/grub/grub.cfg", []byte("x"), 0o600))

		p, err := findLimineConfig(mem)
		require.NoError(t, err)
		assert.Empty(t, p)
	})

	// Synthetic: a non-root scan of a host whose /boot is a FAT partition
	// mounted with umask=077, as the Alpine images mount it.
	t.Run("boot not searchable", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mem, "/boot/limine/limine.conf", []byte(alpine324AwsLimineConf), 0o600))
		fs := &bootDirDeniedFs{Fs: mem, dirs: []string{"/boot"}}

		p, err := findLimineConfig(fs)
		require.Error(t, err)
		assert.Empty(t, p)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})
}

func TestReadLimineConfig(t *testing.T) {
	// Synthetic: an explicit path to a file that does not exist; no target
	// showed this.
	t.Run("missing file", func(t *testing.T) {
		cfg, err := readLimineConfig(afero.NewMemMapFs(), "/boot/limine/limine.conf")
		require.NoError(t, err)
		assert.Nil(t, cfg)
	})

	// Synthetic: a file that stats but cannot be opened; no target showed
	// this.
	t.Run("unreadable file", func(t *testing.T) {
		fs := newUnlistableFs(t, []string{"/boot/limine/limine.conf"}, "/boot/limine/limine.conf")
		cfg, err := readLimineConfig(fs, "/boot/limine/limine.conf")
		require.Error(t, err)
		assert.Nil(t, cfg)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})

	// Synthetic: a file Limine refuses to load; no target showed this.
	t.Run("malformed file", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mem, "/boot/limine.conf", []byte("//Orphan\n"), 0o600))
		cfg, err := readLimineConfig(mem, "/boot/limine.conf")
		require.Error(t, err)
		assert.Nil(t, cfg)
		assert.True(t, errors.Is(err, llx.ErrMalformedData))
	})

	// Synthetic: a file larger than the read bound; no target showed this.
	t.Run("oversized file", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		big := "timeout: 1\n" + strings.Repeat("#", limineMaxConfigSize)
		require.NoError(t, afero.WriteFile(mem, "/boot/limine.conf", []byte(big), 0o600))

		cfg, err := readLimineConfig(mem, "/boot/limine.conf")
		require.Error(t, err)
		assert.Nil(t, cfg)
		assert.True(t, errors.Is(err, llx.ErrMalformedData))
	})

	// Synthetic: a macro bomb, a long macro referenced thousands of times on
	// one line, that would expand to about 60 MB; no target showed this.
	t.Run("macro bomb", func(t *testing.T) {
		bomb := "${A}=" + strings.Repeat("x", 2047) + "\n/Alpine\n    cmdline: " +
			strings.Repeat("${A}", 30000) + "\n"
		mem := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mem, "/boot/limine.conf", []byte(bomb), 0o600))

		cfg, err := readLimineConfig(mem, "/boot/limine.conf")
		require.Error(t, err)
		assert.Nil(t, cfg)
		assert.True(t, errors.Is(err, llx.ErrMalformedData))
	})

	// Measured: the Alpine 3.24 file read through the filesystem.
	t.Run("alpine", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mem, "/boot/limine/limine.conf", []byte(alpine324AwsLimineConf), 0o600))
		cfg, err := readLimineConfig(mem, "/boot/limine/limine.conf")
		require.NoError(t, err)
		require.Len(t, cfg.Entries, 1)
		assert.Equal(t, "boot():/vmlinuz-virt", cfg.Entries[0].Kernel)
	})
}

// Synthetic: many lines, each under the line bound, whose expansions together
// pass the bound on the whole file; no target showed this.
func TestParseLimineConfig_ExpansionBounds(t *testing.T) {
	value := strings.Repeat("x", 2047)
	// 32 references of a 2047-byte macro expand to 65,504 bytes, just within
	// the bound on one line; 80 such lines are 5.2 MB, past the bound on the
	// whole file.
	line := "cmdline: " + strings.Repeat("${A}", 32)
	var b strings.Builder
	b.WriteString("${A}=" + value + "\n/Alpine\n")
	for i := 0; i < 80; i++ {
		b.WriteString(line + "\n")
	}
	_, err := parseLimineConfig(b.String())
	require.ErrorIs(t, err, errLimineTooLarge)

	// One such line is within both bounds, and its value is truncated where
	// Limine truncates it.
	cfg, err := parseLimineConfig("${A}=" + value + "\n/Alpine\n" + line + "\n")
	require.NoError(t, err)
	assert.Len(t, cfg.Entries[0].Cmdline, 4095)

	// 33 references pass the bound on one line.
	_, err = parseLimineConfig("${A}=" + value + "\n/Alpine\ncmdline: " + strings.Repeat("${A}", 33) + "\n")
	require.ErrorIs(t, err, errLimineTooLarge)
}

// Synthetic: a macro value longer than Limine accepts; no target showed this.
func TestParseLimineConfig_MacroValueTooLong(t *testing.T) {
	_, err := parseLimineConfig("${A}=" + strings.Repeat("x", 2048) + "\n")
	require.Error(t, err)
	_, err = parseLimineConfig("${A}=" + strings.Repeat("x", 2047) + "\n")
	require.NoError(t, err)
}

// Synthetic: a macro whose value references another macro. Limine substitutes
// once and does not expand the substituted text; no target showed this.
func TestParseLimineConfig_SinglePassExpansion(t *testing.T) {
	cfg, err := parseLimineConfig("${B}=inner\n${A}=x ${B} y\n/Alpine\n    cmdline: ${A}\n")
	require.NoError(t, err)
	assert.Equal(t, "x ${B} y", cfg.Entries[0].Cmdline)
}
