// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"os"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/powershell"
	"go.mondoo.com/mql/providers/os/resources/windows"
	"go.mondoo.com/mql/utils/syncx"
)

const secureBootVar = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"

func TestReadEfiVarBool(t *testing.T) {
	write := func(t *testing.T, data []byte) afero.Fs {
		t.Helper()
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, efiVarsDir+"/"+secureBootVar, data, 0o444))
		return fs
	}

	t.Run("enabled variable", func(t *testing.T) {
		// 4-byte attribute header + 1-byte data (0x01 = enabled)
		on, err := readEfiVarBool(nil, write(t, []byte{0x06, 0x00, 0x00, 0x00, 0x01}), secureBootVar)
		require.NoError(t, err)
		assert.True(t, on)
	})

	t.Run("disabled variable", func(t *testing.T) {
		// 4-byte attribute header + 1-byte data (0x00 = disabled)
		on, err := readEfiVarBool(nil, write(t, []byte{0x06, 0x00, 0x00, 0x00, 0x00}), secureBootVar)
		require.NoError(t, err)
		assert.False(t, on)
	})

	t.Run("missing variable reads as off", func(t *testing.T) {
		// firmware only exposes the variable once it has one, so absent is a
		// real answer rather than a failure
		on, err := readEfiVarBool(nil, afero.NewMemMapFs(), secureBootVar)
		require.NoError(t, err)
		assert.False(t, on)
	})

	t.Run("truncated file is an error, not off", func(t *testing.T) {
		// Only 3 bytes -- too short to contain attributes + data. Reporting
		// this as "Secure Boot disabled" would be a fabricated finding.
		_, err := readEfiVarBool(nil, write(t, []byte{0x06, 0x00, 0x00}), secureBootVar)
		assert.Error(t, err)
	})
}

// An EFI variable file is a 4-byte attribute header followed by the data.
func TestEfiVarIsOn(t *testing.T) {
	on, err := efiVarIsOn([]byte{6, 0, 0, 0, 1})
	require.NoError(t, err)
	assert.True(t, on)

	off, err := efiVarIsOn([]byte{6, 0, 0, 0, 0})
	require.NoError(t, err)
	assert.False(t, off)
}

// A truncated read must be an error, not a quiet "off". Reporting Secure Boot
// as disabled because the bytes were short is a false security finding.
func TestEfiVarIsOnRejectsShortReads(t *testing.T) {
	for _, data := range [][]byte{nil, {}, {6}, {6, 0, 0, 0}} {
		_, err := efiVarIsOn(data)
		assert.Error(t, err, "%d bytes must not read as a value", len(data))
	}
}

// od(1) is how the variable is read when the filesystem cannot serve it --
// efivarfs rejects the positional reads sftp issues, so over SSH every
// variable otherwise fails.
func TestParseEfiVarOd(t *testing.T) {
	// SetupMode on this host: "Platform is in Setup Mode"
	on, err := parseEfiVarOd("   6   0   0   0   1\n0000005\n")
	require.NoError(t, err)
	assert.True(t, on)

	off, err := parseEfiVarOd("   6   0   0   0   0\n")
	require.NoError(t, err)
	assert.False(t, off)
}

func TestParseEfiVarOdRejectsGarbage(t *testing.T) {
	_, err := parseEfiVarOd("od: /sys/firmware/efi/efivars/x: Permission denied")
	assert.Error(t, err)

	_, err = parseEfiVarOd("")
	assert.Error(t, err, "empty output must not read as off")

	_, err = parseEfiVarOd("   6   0   0   0")
	assert.Error(t, err, "a short variable must not read as off")
}

// Measured: MacBook Pro Mac16,8 (Apple M4 Pro), macOS 27.2.1, 2026-12-05,
// `system_profiler -json SPiBridgeDataType SPHardwareDataType`, trimmed to the
// keys read.
const macosBootSecurityFullSecurity = `{
  "SPHardwareDataType" : [ { "chip_type" : "Apple M4 Pro", "machine_model" : "Mac16,8" } ],
  "SPiBridgeDataType" : [ {
      "ibridge_model_identifier_top" : "Mac16,8",
      "ibridge_sb_sip" : "Enabled",
      "ibridge_sb_ssv" : "Enabled",
      "ibridge_secure_boot" : "Full Security"
  } ]
}`

// Measured: macOS 27.2 and 26.6.2 virtual machines (VirtualMac2,1) with SIP
// disabled, 2026-12-05; bputil -d as root agrees (macOS overridden, CSEC 1).
const macosBootSecurityPermissiveVM = `{
  "SPHardwareDataType" : [ { "chip_type" : "Apple M4 Pro (Virtual)", "machine_model" : "VirtualMac2,1" } ],
  "SPiBridgeDataType" : [ {
      "ibridge_model_identifier_top" : "VirtualMac2,1",
      "ibridge_sb_sip" : "Disabled",
      "ibridge_sb_ssv" : "Enabled",
      "ibridge_secure_boot" : "Permissive Security"
  } ]
}`

func TestParseMacosBootSecurity(t *testing.T) {
	t.Run("apple silicon, full security", func(t *testing.T) {
		efi, enabled, err := parseMacosBootSecurity([]byte(macosBootSecurityFullSecurity))
		require.NoError(t, err)
		require.NotNil(t, efi)
		assert.False(t, *efi, "Apple silicon boots through iBoot, not UEFI")
		require.NotNil(t, enabled)
		assert.True(t, *enabled)
	})

	t.Run("apple silicon VM, permissive security", func(t *testing.T) {
		efi, enabled, err := parseMacosBootSecurity([]byte(macosBootSecurityPermissiveVM))
		require.NoError(t, err)
		require.NotNil(t, efi)
		assert.False(t, *efi)
		require.NotNil(t, enabled)
		assert.False(t, *enabled)
	})

	// Synthetic: the other Apple silicon policy and the T2 policies; no target
	// showed these.
	for policy, want := range map[string]bool{
		"Reduced Security": true,
		"Medium Security":  true,
		"No Security":      false,
	} {
		t.Run(policy, func(t *testing.T) {
			_, enabled, err := parseMacosBootSecurity([]byte(`{"SPiBridgeDataType":[{"ibridge_secure_boot":"` + policy + `"}]}`))
			require.NoError(t, err)
			require.NotNil(t, enabled)
			assert.Equal(t, want, *enabled)
		})
	}

	t.Run("intel mac without a T2 chip", func(t *testing.T) {
		// Synthetic: an Intel Mac with no security chip reports no
		// iBridge record; no target showed this.
		efi, enabled, err := parseMacosBootSecurity([]byte(`{"SPHardwareDataType":[{"cpu_type":"Quad-Core Intel Core i7"}],"SPiBridgeDataType":[]}`))
		require.NoError(t, err)
		require.NotNil(t, efi)
		assert.True(t, *efi)
		assert.Nil(t, enabled, "no policy to read must be null, not false")
	})

	t.Run("unknown policy is an error", func(t *testing.T) {
		// Synthetic: a policy name this code does not know; no target showed this.
		_, _, err := parseMacosBootSecurity([]byte(`{"SPiBridgeDataType":[{"ibridge_secure_boot":"Sicherheit"}]}`))
		assert.Error(t, err)
	})

	t.Run("garbage is an error", func(t *testing.T) {
		// Synthetic: output that is not JSON; no target showed this.
		_, _, err := parseMacosBootSecurity([]byte("system_profiler: command not found"))
		assert.Error(t, err)
	})
}

// Measured: Oracle Solaris 11.4.86 on OCI (x86, UEFI boot), 2026-12-05,
// `prtconf -pv`, trimmed to the EFI properties and their neighbours.
const prtconfUefiBoot = `System Configuration:  Oracle Corporation  i86pc
Memory size: 16384 Megabytes
System Peripherals (PROM Nodes):

Node 0x000001
    efi-systab:  7f7ec018.00000000
    efi-systype:  '64'
    name:  'i86pc'
`

func TestPrtconfHasEfiSystab(t *testing.T) {
	assert.True(t, prtconfHasEfiSystab(prtconfUefiBoot))
	// Synthetic: a BIOS boot publishes no EFI system table; no target showed this.
	assert.False(t, prtconfHasEfiSystab("System Configuration:  Oracle Corporation  i86pc\nNode 0x000001\n    name:  'i86pc'\n"))
}

func newSecurebootRuntime(t *testing.T, pf *inventory.Platform, data *mock.TomlData) *plugin.Runtime {
	t.Helper()
	conn, err := mock.New(0, &inventory.Asset{Platform: pf}, mock.WithData(data))
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// securebootFields returns each field's value, or nil when it reads as null.
func securebootFields(t *testing.T, s *mqlMachineSecureboot) (efi, enabled, setupMode *bool) {
	t.Helper()
	read := func(v *plugin.TValue[bool]) *bool {
		require.NoError(t, v.Error)
		if v.State&plugin.StateIsNull != 0 {
			return nil
		}
		return &v.Data
	}
	return read(s.GetEfi()), read(s.GetEnabled()), read(s.GetSetupMode())
}

func TestParseAixSecureBootPolicy(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		// Measured: AIX 7.2 TL5 SP13 and 7.3 TL4 SP2, 2026-12-05
		{"Policy_0(Disabled)", false},
		// Synthetic: the other labels cfgsys_chrp on AIX 7.3 TL4 writes; no
		// partition with secure boot on was available.
		{"Policy_1(Enabled,Log-Only)", true},
		{"Policy_2(Enabled,Stop-Check-Fail)", true},
		{"Policy_3(Enabled,Stop-Untrusted,dev-mem-write-off)", true},
		{"Policy_4(Enabled,Stop-Untrusted,dev-mem-write-off,KDB-off)", true},
	}
	for _, tt := range tests {
		got, err := parseAixSecureBootPolicy(tt.value)
		require.NoError(t, err, tt.value)
		assert.Equal(t, tt.want, *got, tt.value)
	}
	for _, bad := range []string{"", "Disabled", "Policy_(x)"} {
		_, err := parseAixSecureBootPolicy(bad)
		assert.Error(t, err, bad)
	}
}

func TestMachineSecurebootByPlatform(t *testing.T) {
	t.Run("macos", func(t *testing.T) {
		rt := newSecurebootRuntime(t,
			&inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}},
			&mock.TomlData{Commands: map[string]*mock.Command{
				macosBootSecurityCmd: {Stdout: macosBootSecurityFullSecurity},
			}})
		efi, enabled, setupMode := securebootFields(t, &mqlMachineSecureboot{MqlRuntime: rt})
		assert.Equal(t, new(false), efi)
		assert.Equal(t, new(true), enabled)
		assert.Nil(t, setupMode, "macOS has no UEFI setup mode")
	})

	t.Run("solaris", func(t *testing.T) {
		rt := newSecurebootRuntime(t,
			&inventory.Platform{Name: "solaris", Family: []string{"unix", "os"}},
			&mock.TomlData{Commands: map[string]*mock.Command{
				"/usr/sbin/prtconf -pv": {Stdout: prtconfUefiBoot},
			}})
		efi, enabled, setupMode := securebootFields(t, &mqlMachineSecureboot{MqlRuntime: rt})
		assert.Equal(t, new(true), efi)
		assert.Nil(t, enabled, "Solaris reports no Secure Boot state")
		assert.Nil(t, setupMode)
	})

	windowsRuntime := func(t *testing.T, fixture string) *plugin.Runtime {
		stdout, err := os.ReadFile("windows/testdata/" + fixture)
		require.NoError(t, err)
		return newSecurebootRuntime(t,
			&inventory.Platform{Name: "windows", Family: []string{"windows", "os"}},
			&mock.TomlData{Commands: map[string]*mock.Command{
				powershell.Encode(windows.PSConfirmSecureBoot): {Stdout: string(stdout)},
			}})
	}

	// Measured: the output a standard user gets on a UEFI host with Secure
	// Boot on (see windows.TestParseSecureBootRefusedOnUefi). efi is known;
	// enabled and setupMode were refused and must be Forbidden errors, never
	// false.
	t.Run("windows standard user on uefi", func(t *testing.T) {
		s := &mqlMachineSecureboot{MqlRuntime: windowsRuntime(t, "secureboot_refused_uefi.json")}

		efi := s.GetEfi()
		require.NoError(t, efi.Error)
		assert.True(t, efi.Data)

		for name, v := range map[string]*plugin.TValue[bool]{"enabled": s.GetEnabled(), "setupMode": s.GetSetupMode()} {
			require.Error(t, v.Error, name)
			assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(v.Error), name)
		}
	})

	// Measured: a standard user on a legacy BIOS host (see
	// windows.TestParseSecureBootRefusedOnLegacyBios). Everything is known.
	t.Run("windows standard user on legacy bios", func(t *testing.T) {
		efi, enabled, setupMode := securebootFields(t, &mqlMachineSecureboot{MqlRuntime: windowsRuntime(t, "secureboot_refused_legacy_bios.json")})
		assert.Equal(t, new(false), efi)
		assert.Equal(t, new(false), enabled)
		assert.Equal(t, new(false), setupMode)
	})

	t.Run("windows administrator on uefi in setup mode", func(t *testing.T) {
		efi, enabled, setupMode := securebootFields(t, &mqlMachineSecureboot{MqlRuntime: windowsRuntime(t, "secureboot_uefi_setupmode.json")})
		assert.Equal(t, new(true), efi)
		assert.Equal(t, new(false), enabled)
		assert.Equal(t, new(true), setupMode)
	})

	aix := &inventory.Platform{Name: "aix", Family: []string{"unix", "os"}}
	t.Run("aix 7.3 policy 0", func(t *testing.T) {
		// Measured: AIX 7.2 TL5 SP13 and 7.3 TL4 SP2 on PowerVS, 2026-12-05
		rt := newSecurebootRuntime(t, aix, &mock.TomlData{Commands: map[string]*mock.Command{
			aixSecureBootCmd: {Stdout: "Policy_0(Disabled)\n"},
		}})
		efi, enabled, setupMode := securebootFields(t, &mqlMachineSecureboot{MqlRuntime: rt})
		assert.Nil(t, efi)
		assert.Equal(t, new(false), enabled)
		assert.Nil(t, setupMode)
	})

	t.Run("aix 7.1 has no attribute", func(t *testing.T) {
		// Measured: AIX 7.1 TL5 SP9, 2026-12-05
		rt := newSecurebootRuntime(t, aix, &mock.TomlData{Commands: map[string]*mock.Command{
			aixSecureBootCmd: {ExitStatus: 255, Stdout: "lsattr: 0514-528 The \"secure_boot\" attribute does not exist in the predefined\n\tdevice configuration database.\n"},
		}})
		efi, enabled, setupMode := securebootFields(t, &mqlMachineSecureboot{MqlRuntime: rt})
		assert.Nil(t, efi)
		assert.Nil(t, enabled)
		assert.Nil(t, setupMode)
	})

	t.Run("aix lsattr fails", func(t *testing.T) {
		// Synthetic: any other failure is an error, not null or false.
		rt := newSecurebootRuntime(t, aix, &mock.TomlData{Commands: map[string]*mock.Command{
			aixSecureBootCmd: {ExitStatus: 1, Stdout: "lsattr: 0514-519 The following device was not found in the customized\n"},
		}})
		s := &mqlMachineSecureboot{MqlRuntime: rt}
		assert.Error(t, s.GetEnabled().Error)
	})

	t.Run("linux legacy boot", func(t *testing.T) {
		// Synthetic: no /sys/firmware/efi means a BIOS boot.
		rt := newSecurebootRuntime(t,
			&inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}},
			&mock.TomlData{})
		efi, enabled, setupMode := securebootFields(t, &mqlMachineSecureboot{MqlRuntime: rt})
		assert.Equal(t, new(false), efi)
		assert.Equal(t, new(false), enabled)
		assert.Equal(t, new(false), setupMode)
	})

	t.Run("linux uefi with secure boot", func(t *testing.T) {
		// Synthetic: the EFI variables of a host with Secure Boot on.
		rt := newSecurebootRuntime(t,
			&inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}},
			&mock.TomlData{Files: map[string]*mock.MockFileData{
				"/sys/firmware/efi": {Path: "/sys/firmware/efi", StatData: mock.FileInfo{IsDir: true, Mode: os.ModeDir | 0o755}},
				efiVarsDir + "/" + secureBootVar: {
					Path: efiVarsDir + "/" + secureBootVar, Content: string([]byte{6, 0, 0, 0, 1}),
				},
			}})
		efi, enabled, setupMode := securebootFields(t, &mqlMachineSecureboot{MqlRuntime: rt})
		assert.Equal(t, new(true), efi)
		assert.Equal(t, new(true), enabled)
		assert.Equal(t, new(false), setupMode, "an absent SetupMode variable reads as off")
	})
}

// securebootFixture reads an EFI variable as efivarfs serves it: the 4-byte
// attributes, then the data.
func securebootFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/secureboot/" + name)
	require.NoError(t, err)
	return data
}

// certificateNames returns the subject common name of each DER certificate.
func certificateNames(t *testing.T, certs [][]byte) []string {
	t.Helper()
	names := make([]string, 0, len(certs))
	for _, der := range certs {
		c, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		names = append(names, c.Subject.CommonName)
	}
	return names
}

// Measured: the key databases of an edk2 aarch64 firmware whose variable
// store virt-fw-vars --enroll-redhat --secure-boot filled, read from
// /sys/firmware/efi/efivars of a Debian 13 guest on 2026-12-09. The expected
// names and hash are what `virt-fw-vars -pv` printed for the same store.
func TestParseEfiSignatureLists(t *testing.T) {
	parse := func(t *testing.T, name string) *efiSignatures {
		t.Helper()
		sigs, err := parseEfiSignatureLists(securebootFixture(t, name)[4:])
		require.NoError(t, err)
		return sigs
	}

	pk := parse(t, "PK-"+efiGlobalVariable)
	assert.Equal(t, []string{"Red Hat Secure Boot (PK/KEK key 1)"}, certificateNames(t, pk.certificates))
	assert.Empty(t, pk.sha256)

	kek := parse(t, "KEK-"+efiGlobalVariable)
	assert.Equal(t, []string{
		"Red Hat Secure Boot (PK/KEK key 1)",
		"Microsoft Corporation KEK CA 2011",
		"Microsoft Corporation KEK 2K CA 2023",
	}, certificateNames(t, kek.certificates))

	db := parse(t, "db-"+efiImageSecurityDatabase)
	assert.Equal(t, []string{
		"Microsoft Windows Production PCA 2011",
		"Windows UEFI CA 2023",
		"Microsoft Corporation UEFI CA 2011",
		"Microsoft UEFI CA 2023",
		"Microsoft Option ROM UEFI CA 2023",
	}, certificateNames(t, db.certificates))

	dbx := parse(t, "dbx-"+efiImageSecurityDatabase)
	assert.Empty(t, dbx.certificates)
	assert.Equal(t, []string{"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}, dbx.sha256)
}

// Synthetic: list shapes no firmware showed.
func TestParseEfiSignatureListsShapes(t *testing.T) {
	list := func(sigType []byte, headerSize int, sigs ...[]byte) []byte {
		sigSize := 16 + len(sigs[0])
		buf := make([]byte, 28+headerSize)
		copy(buf, sigType)
		binary.LittleEndian.PutUint32(buf[16:], uint32(28+headerSize+len(sigs)*sigSize))
		binary.LittleEndian.PutUint32(buf[20:], uint32(headerSize))
		binary.LittleEndian.PutUint32(buf[24:], uint32(sigSize))
		for _, s := range sigs {
			buf = append(buf, make([]byte, 16)...) // owner GUID
			buf = append(buf, s...)
		}
		return buf
	}
	sha1GUID := []byte{0x12, 0xa5, 0x6c, 0x82, 0x10, 0xcf, 0xc9, 0x4a, 0xb1, 0x87, 0xbe, 0x01, 0x49, 0x66, 0x31, 0xbd}
	hashA := bytes.Repeat([]byte{0xaa}, 32)
	hashB := bytes.Repeat([]byte{0xbb}, 32)

	t.Run("several lists, an unknown type skipped, a header skipped", func(t *testing.T) {
		data := append(list(efiCertSHA256GUID, 0, hashA, hashB), list(sha1GUID, 0, bytes.Repeat([]byte{1}, 20))...)
		data = append(data, list(efiCertSHA256GUID, 4, hashB)...)
		sigs, err := parseEfiSignatureLists(data)
		require.NoError(t, err)
		assert.Equal(t, []string{hex.EncodeToString(hashA), hex.EncodeToString(hashB), hex.EncodeToString(hashB)}, sigs.sha256)
	})

	t.Run("empty database", func(t *testing.T) {
		sigs, err := parseEfiSignatureLists(nil)
		require.NoError(t, err)
		assert.Empty(t, sigs.certificates)
		assert.Empty(t, sigs.sha256)
	})

	t.Run("truncated list is an error", func(t *testing.T) {
		data := list(efiCertSHA256GUID, 0, hashA, hashB)
		_, err := parseEfiSignatureLists(data[:len(data)-1])
		assert.Error(t, err)
		_, err = parseEfiSignatureLists(data[:20])
		assert.Error(t, err)
	})

	t.Run("signatures that do not divide the list are an error", func(t *testing.T) {
		data := list(efiCertSHA256GUID, 0, hashA)
		binary.LittleEndian.PutUint32(data[24:], 40)
		_, err := parseEfiSignatureLists(data)
		assert.Error(t, err)
	})
}

func TestFetchLinuxSecurebootKeys(t *testing.T) {
	linux := &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}}
	efiDir := &mock.MockFileData{Path: "/sys/firmware/efi", StatData: mock.FileInfo{IsDir: true, Mode: os.ModeDir | 0o755}}
	file := func(name string) *mock.MockFileData {
		return &mock.MockFileData{Path: efiVarsDir + "/" + name, Data: securebootFixture(t, name), StatData: mock.FileInfo{Mode: 0o644}}
	}

	// Measured: the efivarfs of the guest TestParseEfiSignatureLists reads.
	t.Run("enrolled keys", func(t *testing.T) {
		files := map[string]*mock.MockFileData{"/sys/firmware/efi": efiDir}
		for _, name := range []string{"PK-" + efiGlobalVariable, "KEK-" + efiGlobalVariable, "db-" + efiImageSecurityDatabase, "dbx-" + efiImageSecurityDatabase} {
			f := file(name)
			files[f.Path] = f
		}
		s := &mqlMachineSecureboot{MqlRuntime: newSecurebootRuntime(t, linux, &mock.TomlData{Files: files})}
		keys, err := s.fetchKeys()
		require.NoError(t, err)
		assert.Len(t, keys.pk.certificates, 1)
		assert.Len(t, keys.kek.certificates, 3)
		assert.Len(t, keys.db.certificates, 5)
		assert.Len(t, keys.dbx.sha256, 1)
	})

	// Synthetic: firmware in setup mode holds no PK; no target showed this.
	t.Run("absent variables are empty, not null", func(t *testing.T) {
		s := &mqlMachineSecureboot{MqlRuntime: newSecurebootRuntime(t, linux, &mock.TomlData{Files: map[string]*mock.MockFileData{"/sys/firmware/efi": efiDir}})}
		keys, err := s.fetchKeys()
		require.NoError(t, err)
		require.NotNil(t, keys.pk)
		assert.Empty(t, keys.pk.certificates)
		require.NotNil(t, keys.dbx)
		assert.Empty(t, keys.dbx.sha256)
	})

	// Measured: a debian:13 container has no /sys/firmware/efi, and every key
	// field read null.
	t.Run("legacy boot has no key databases", func(t *testing.T) {
		s := &mqlMachineSecureboot{MqlRuntime: newSecurebootRuntime(t, linux, &mock.TomlData{})}
		keys, err := s.fetchKeys()
		require.NoError(t, err)
		assert.Nil(t, keys.pk)
		assert.Nil(t, keys.kek)
		assert.Nil(t, keys.db)
		assert.Nil(t, keys.dbx)
	})
}

// Synthetic: no Windows host was measured; the PK bytes are the measured
// efivarfs PK without its attributes, as Get-SecureBootUEFI returns them.
func TestWindowsSecurebootKeys(t *testing.T) {
	pk := base64.StdEncoding.EncodeToString(securebootFixture(t, "PK-"+efiGlobalVariable)[4:])
	vars := map[string]windows.SecureBootVariable{
		"PK":  {Bytes: pk},
		"KEK": {Absent: true},
		"db":  {Absent: true},
		"dbx": {Absent: true},
	}

	keys, err := windowsSecurebootKeys(&windows.SecureBootKeys{Variables: vars})
	require.NoError(t, err)
	assert.Equal(t, []string{"Red Hat Secure Boot (PK/KEK key 1)"}, certificateNames(t, keys.pk.certificates))
	require.NotNil(t, keys.kek, "an absent variable is an empty database")
	assert.Empty(t, keys.kek.certificates)

	_, err = windowsSecurebootKeys(&windows.SecureBootKeys{Refused: true})
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))

	keys, err = windowsSecurebootKeys(&windows.SecureBootKeys{NotEfi: true})
	require.NoError(t, err)
	assert.Nil(t, keys.pk, "a legacy BIOS host has no key databases")

	_, err = windowsSecurebootKeys(&windows.SecureBootKeys{Error: "db: System.ComponentModel.Win32Exception: boom"})
	assert.Error(t, err)

	_, err = windowsSecurebootKeys(&windows.SecureBootKeys{Variables: map[string]windows.SecureBootVariable{"PK": {Absent: true}}})
	assert.Error(t, err, "a variable the script did not report is not an empty database")
}
