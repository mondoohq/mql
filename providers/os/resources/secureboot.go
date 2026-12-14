// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/powershell"
	"go.mondoo.com/mql/providers/os/resources/windows"
)

// EFI variable GUID for global Secure Boot variables.
const efiGlobalVariable = "8be4df61-93ca-11d2-aa0d-00e098032b8c"

// EFI variable GUID of the signature databases db and dbx
// (EFI_IMAGE_SECURITY_DATABASE_GUID).
const efiImageSecurityDatabase = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"

// Directory the kernel exposes the EFI variables under.
const efiVarsDir = "/sys/firmware/efi/efivars"

// mqlMachineSecurebootInternal caches the Secure Boot state. A nil value is
// one the platform does not report, which reads as null rather than false.
type mqlMachineSecurebootInternal struct {
	once           sync.Once
	cacheEfi       *bool
	cacheEnabled   *bool
	cacheSetupMode *bool
	fetchErr       error
	// Per-field errors, for a platform that refuses some values but not all.
	cacheEfiErr       error
	cacheEnabledErr   error
	cacheSetupModeErr error

	// The key databases are read on their own, since reading them costs more
	// than the status and on Windows needs administrator rights.
	keysOnce sync.Once
	keys     *securebootKeys
	keysErr  error
}

func (s *mqlMachineSecureboot) id() (string, error) {
	return "machine.secureboot", nil
}

// fetchStatus determines the Secure Boot state once and caches the result. On
// Windows it queries the UEFI firmware via PowerShell; on Linux it reads the
// EFI firmware variables directly; on macOS it reads the boot security policy
// from system_profiler; on Solaris it reads the boot firmware type from the
// PROM device tree; on AIX it reads the partition's secure boot policy. Other
// platforms report nothing, so every field is null.
func (s *mqlMachineSecureboot) fetchStatus() error {
	s.once.Do(func() {
		conn := s.MqlRuntime.Connection.(shared.Connection)

		var pf *inventory.Platform
		if asset := conn.Asset(); asset != nil {
			pf = asset.Platform
		}

		switch {
		case pf != nil && pf.IsFamily("windows"):
			s.fetchErr = s.fetchWindowsStatus(conn)
		case pf != nil && pf.IsFamily("darwin"):
			s.fetchErr = s.fetchMacosStatus(conn)
		case pf != nil && pf.Name == "solaris":
			s.fetchErr = s.fetchSolarisStatus(conn)
		case pf != nil && pf.Name == "aix":
			s.fetchErr = s.fetchAixStatus(conn)
		case pf == nil || pf.IsFamily("linux"):
			s.fetchErr = s.fetchLinuxStatus(conn)
		}
	})
	return s.fetchErr
}

// fetchLinuxStatus reads the EFI variables the kernel exposes under
// /sys/firmware/efi.
func (s *mqlMachineSecureboot) fetchLinuxStatus(conn shared.Connection) error {
	fs := conn.FileSystem()

	// Check if the system is booted in EFI mode by looking for /sys/firmware/efi.
	if _, err := fs.Stat("/sys/firmware/efi"); err != nil {
		// No EFI directory means legacy BIOS boot, so no Secure Boot is possible.
		s.cacheEfi, s.cacheEnabled, s.cacheSetupMode = new(false), new(false), new(false)
		return nil
	}
	s.cacheEfi = new(true)

	enabled, err := readEfiVarBool(conn, fs, "SecureBoot-"+efiGlobalVariable)
	if err != nil {
		return err
	}
	s.cacheEnabled = &enabled

	setupMode, err := readEfiVarBool(conn, fs, "SetupMode-"+efiGlobalVariable)
	if err != nil {
		return err
	}
	s.cacheSetupMode = &setupMode
	return nil
}

// macosBootSecurityCmd reads the boot security policy (SPiBridgeDataType) and
// the processor (SPHardwareDataType). Both are readable without root.
const macosBootSecurityCmd = "system_profiler -json SPiBridgeDataType SPHardwareDataType"

// fetchMacosStatus reads the boot security policy of a Mac. macOS has no UEFI
// key enrollment, so setupMode stays null.
func (s *mqlMachineSecureboot) fetchMacosStatus(conn shared.Connection) error {
	stdout, err := runSecurebootCmd(conn, macosBootSecurityCmd)
	if err != nil {
		return err
	}
	s.cacheEfi, s.cacheEnabled, err = parseMacosBootSecurity([]byte(stdout))
	return err
}

// parseMacosBootSecurity reads `system_profiler -json SPiBridgeDataType
// SPHardwareDataType`. Apple silicon boots through iBoot, not UEFI; Intel Macs
// boot through EFI. Secure Boot is the policy ibridge_secure_boot names: Full
// or Reduced Security on Apple silicon and Full or Medium Security on the T2
// chip verify the signature of the operating system, Permissive Security and
// No Security do not. A Mac that reports no policy, such as an Intel Mac
// without a T2 chip, leaves enabled nil: there is nothing to read it from.
func parseMacosBootSecurity(data []byte) (efi *bool, enabled *bool, err error) {
	var report struct {
		IBridge []struct {
			SecureBoot string `json:"ibridge_secure_boot"`
		} `json:"SPiBridgeDataType"`
		Hardware []struct {
			ChipType string `json:"chip_type"`
			CPUType  string `json:"cpu_type"`
		} `json:"SPHardwareDataType"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, nil, fmt.Errorf("could not parse system_profiler output: %w", err)
	}

	if len(report.Hardware) > 0 {
		hw := report.Hardware[0]
		switch {
		case strings.HasPrefix(hw.ChipType, "Apple"):
			efi = new(false)
		case strings.Contains(hw.CPUType, "Intel"):
			efi = new(true)
		}
	}

	if len(report.IBridge) > 0 {
		policy := strings.TrimSpace(report.IBridge[0].SecureBoot)
		switch policy {
		case "":
		case "Full Security", "Reduced Security", "Medium Security":
			enabled = new(true)
		case "Permissive Security", "No Security":
			enabled = new(false)
		default:
			return nil, nil, fmt.Errorf("unrecognized macOS boot security policy %q", policy)
		}
	}
	return efi, enabled, nil
}

// fetchSolarisStatus reads whether Solaris booted through UEFI. The x86 boot
// loader publishes the EFI system table in the PROM device tree only on a
// UEFI boot. Solaris has no interface that reports the Secure Boot variables,
// so enabled and setupMode stay null.
func (s *mqlMachineSecureboot) fetchSolarisStatus(conn shared.Connection) error {
	stdout, err := runSecurebootCmd(conn, "/usr/sbin/prtconf -pv")
	if err != nil {
		return err
	}
	efi := prtconfHasEfiSystab(stdout)
	s.cacheEfi = &efi
	return nil
}

// prtconfHasEfiSystab reports whether `prtconf -pv` output carries the
// efi-systab property of a UEFI boot.
func prtconfHasEfiSystab(out string) bool {
	for line := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "efi-systab:") {
			return true
		}
	}
	return false
}

// aixSecureBootCmd reads the partition's secure boot policy, which the HMC or
// PowerVS console sets. AIX 7.2 TL5 and later have the attribute; any user
// can read it.
//
// stderr goes to stdout: over SSH on AIX 7.1 the message of a command sshd
// runs on its own arrives on neither stream.
const aixSecureBootCmd = "lsattr -El sys0 -a secure_boot -F value 2>&1"

// aixNoAttribute is the lsattr message for an attribute this AIX level does
// not define (AIX 7.1).
const aixNoAttribute = "0514-528"

// fetchAixStatus reads the secure boot policy of an AIX partition. POWER
// firmware has no UEFI key enrollment, so efi and setupMode stay null. An
// AIX level without the attribute leaves enabled null.
func (s *mqlMachineSecureboot) fetchAixStatus(conn shared.Connection) error {
	cmd, err := conn.RunCommand(aixSecureBootCmd)
	if err != nil {
		return err
	}
	stdout, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return err
	}
	if cmd.ExitStatus != 0 {
		if strings.Contains(string(stdout), aixNoAttribute) {
			return nil
		}
		return fmt.Errorf("lsattr -El sys0 -a secure_boot failed with exit code %d: %s", cmd.ExitStatus, strings.TrimSpace(string(stdout)))
	}
	s.cacheEnabled, err = parseAixSecureBootPolicy(string(stdout))
	return err
}

// parseAixSecureBootPolicy reads the secure_boot attribute of sys0, which
// cfgsys_chrp writes as Policy_<n> and a label: Policy_0(Disabled),
// Policy_1(Enabled,Log-Only), Policy_2(Enabled,Stop-Check-Fail), and from
// Policy_3 on (Enabled,Stop-Untrusted,...). Secure boot is enabled from
// policy 1 on, as the label says; at policy 1 the firmware verifies and logs
// but does not stop an untrusted boot.
func parseAixSecureBootPolicy(value string) (*bool, error) {
	value = strings.TrimSpace(value)
	rest, ok := strings.CutPrefix(value, "Policy_")
	if !ok {
		return nil, fmt.Errorf("unrecognized AIX secure boot policy %q", value)
	}
	digits := rest
	if i := strings.IndexFunc(rest, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		digits = rest[:i]
	}
	n, err := strconv.Atoi(digits)
	if err != nil {
		return nil, fmt.Errorf("unrecognized AIX secure boot policy %q", value)
	}
	return new(n > 0), nil
}

func runSecurebootCmd(conn shared.Connection, command string) (string, error) {
	cmd, err := conn.RunCommand(command)
	if err != nil {
		return "", err
	}
	if cmd.ExitStatus != 0 {
		stderr, _ := io.ReadAll(cmd.Stderr)
		return "", fmt.Errorf("%s failed with exit code %d: %s", command, cmd.ExitStatus, strings.TrimSpace(string(stderr)))
	}
	stdout, err := io.ReadAll(cmd.Stdout)
	return string(stdout), err
}

// fetchWindowsStatus queries the UEFI firmware through PowerShell. A legacy
// BIOS host yields efi=false and enabled=false rather than an error. A value
// the caller is not allowed to read is a refusal (llx.Forbidden) on that field.
func (s *mqlMachineSecureboot) fetchWindowsStatus(conn shared.Connection) error {
	executedCmd, err := conn.RunCommand(powershell.Encode(windows.PSConfirmSecureBoot))
	if err != nil {
		return err
	}
	if executedCmd.ExitStatus != 0 {
		stderr, _ := io.ReadAll(executedCmd.Stderr)
		return errors.New("failed to determine Secure Boot state: " + string(stderr))
	}

	status, err := windows.ParseSecureBoot(executedCmd.Stdout)
	if err != nil {
		return err
	}
	return s.setWindowsStatus(status)
}

// errSecureBootRefused is the refusal for a Secure Boot value that only an
// administrator can read on Windows.
var errSecureBootRefused = errors.New("reading the UEFI Secure Boot variables requires administrator rights: Confirm-SecureBootUEFI was refused")

// setWindowsStatus caches a parsed Windows reading. A value the script could
// not read stays nil and reads null, or, when the caller was refused, carries
// a Forbidden error.
func (s *mqlMachineSecureboot) setWindowsStatus(status *windows.SecureBootStatus) error {
	if status.Error != "" {
		return errors.New("failed to determine Secure Boot state: " + status.Error)
	}
	s.cacheEfi = status.Efi
	s.cacheEnabled = status.Enabled
	s.cacheSetupMode = status.SetupMode
	if status.Refused {
		refused := llx.Forbidden(errSecureBootRefused)
		if status.Efi == nil {
			s.cacheEfiErr = refused
		}
		if status.Enabled == nil {
			s.cacheEnabledErr = refused
		}
		if status.SetupMode == nil {
			s.cacheSetupModeErr = refused
		}
	}
	return nil
}

// readEfiVarBool reads an EFI variable from /sys/firmware/efi/efivars/ and
// returns true if its data byte is 1. EFI variable files contain a 4-byte
// attribute header followed by the variable data.
//
// A variable that is simply absent reads as false: firmware only exposes the
// Secure Boot variables once it has them. Any other read failure is returned,
// never flattened into false -- reporting "Secure Boot is off" because the
// bytes could not be read turns an unknown into a security finding, or hides
// one.
func readEfiVarBool(conn shared.Connection, fs afero.Fs, name string) (bool, error) {
	data, err := readEfiVarBytes(conn, fs, name)
	if err != nil {
		return false, err
	}
	if data == nil {
		return false, nil
	}
	return efiVarIsOn(data)
}

// readEfiVarString reads an EFI variable that holds text. A variable that is
// absent reads as an empty string, since firmware exposes a variable only once
// it has one to expose.
func readEfiVarString(conn shared.Connection, fs afero.Fs, name string) (string, error) {
	data, err := readEfiVarBytes(conn, fs, name)
	if err != nil {
		return "", err
	}
	if data == nil {
		return "", nil
	}
	return parseEfiVarString(data)
}

// readEfiVarBytes reads an EFI variable's contents, header included. A variable
// that is simply absent reads as nil with no error; any other read failure is
// returned, never flattened into an empty value.
func readEfiVarBytes(conn shared.Connection, fs afero.Fs, name string) ([]byte, error) {
	path := efiVarsDir + "/" + name

	data, err := afero.ReadFile(fs, path)
	if err == nil {
		return data, nil
	}
	if errors.Is(err, iofs.ErrNotExist) {
		return nil, nil
	}

	// efivarfs rejects the positional reads sftp issues, so over SSH every
	// variable fails with SSH_FX_FAILURE even though the file is readable.
	// Read the bytes through a command when the connection has one.
	if conn.Capabilities().Has(shared.Capability_RunCommand) {
		return readEfiVarBytesCmd(conn, path)
	}

	return nil, err
}

// efiVarIsOn reads the variable's data byte. The data portion starts after the
// 4-byte EFI variable attributes header; for SecureBoot/SetupMode it is a
// single uint8, 1 = on, 0 = off.
func efiVarIsOn(data []byte) (bool, error) {
	if len(data) < 5 {
		return false, fmt.Errorf("EFI variable is %d bytes, expected at least 5", len(data))
	}
	return data[4] == 1, nil
}

// readEfiVarBytesCmd reads an EFI variable with od(1), which prints the bytes
// as decimal so they survive the command channel intact.
func readEfiVarBytesCmd(conn shared.Connection, path string) ([]byte, error) {
	cmd, err := conn.RunCommand("od -An -tu1 -- " + shared.ShellEscape(path))
	if err != nil {
		return nil, err
	}
	if cmd.ExitStatus != 0 {
		stderr, _ := io.ReadAll(cmd.Stderr)
		return nil, fmt.Errorf("cannot read %s: %s", path, strings.TrimSpace(string(stderr)))
	}

	stdout, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return nil, err
	}
	return parseEfiVarOdBytes(string(stdout))
}

// parseEfiVarOd turns "od -An -tu1" output into the variable's data byte.
func parseEfiVarOd(out string) (bool, error) {
	data, err := parseEfiVarOdBytes(out)
	if err != nil {
		return false, err
	}
	return efiVarIsOn(data)
}

// parseEfiVarOdBytes turns "od -An -tu1" output back into the bytes it printed.
func parseEfiVarOdBytes(out string) ([]byte, error) {
	fields := strings.Fields(out)
	data := make([]byte, 0, len(fields))
	for _, f := range fields {
		b, err := strconv.ParseUint(f, 10, 8)
		if err != nil {
			return nil, fmt.Errorf("unexpected od output %q", f)
		}
		data = append(data, byte(b))
	}
	return data, nil
}

func (s *mqlMachineSecureboot) efi() (bool, error) {
	if err := s.fetchStatus(); err != nil {
		return false, err
	}
	if s.cacheEfiErr != nil {
		return false, s.cacheEfiErr
	}
	return securebootValue(s.cacheEfi, &s.Efi)
}

func (s *mqlMachineSecureboot) enabled() (bool, error) {
	if err := s.fetchStatus(); err != nil {
		return false, err
	}
	if s.cacheEnabledErr != nil {
		return false, s.cacheEnabledErr
	}
	return securebootValue(s.cacheEnabled, &s.Enabled)
}

func (s *mqlMachineSecureboot) setupMode() (bool, error) {
	if err := s.fetchStatus(); err != nil {
		return false, err
	}
	if s.cacheSetupModeErr != nil {
		return false, s.cacheSetupModeErr
	}
	return securebootValue(s.cacheSetupMode, &s.SetupMode)
}

// securebootValue returns a cached value, or marks the field null when the
// platform did not report it.
func securebootValue(v *bool, field *plugin.TValue[bool]) (bool, error) {
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *v, nil
}

// securebootKeys holds the parsed key databases. A nil value is one the
// platform does not report.
type securebootKeys struct {
	pk, kek, db, dbx *efiSignatures
}

// efiSignatures is the content of one EFI signature database.
type efiSignatures struct {
	// certificates are the DER encoded X.509 entries.
	certificates [][]byte
	// sha256 are the hex encoded SHA-256 hash entries.
	sha256 []string
}

func (s *mqlMachineSecureboot) fetchKeys() (*securebootKeys, error) {
	s.keysOnce.Do(func() {
		conn := s.MqlRuntime.Connection.(shared.Connection)
		var pf *inventory.Platform
		if asset := conn.Asset(); asset != nil {
			pf = asset.Platform
		}
		switch {
		case pf != nil && pf.IsFamily("windows"):
			s.keys, s.keysErr = fetchWindowsSecurebootKeys(conn)
		case pf == nil || pf.IsFamily("linux"):
			s.keys, s.keysErr = fetchLinuxSecurebootKeys(conn)
		default:
			// macOS has no UEFI key databases; Solaris and AIX expose none.
			s.keys = &securebootKeys{}
		}
	})
	return s.keys, s.keysErr
}

// fetchLinuxSecurebootKeys reads PK, KEK, db and dbx from efivarfs. A host
// that did not boot through EFI has no key databases, which reads as null.
func fetchLinuxSecurebootKeys(conn shared.Connection) (*securebootKeys, error) {
	fs := conn.FileSystem()
	if _, err := fs.Stat("/sys/firmware/efi"); err != nil {
		return &securebootKeys{}, nil
	}
	read := func(name string) (*efiSignatures, error) {
		data, err := readEfiVarBytes(conn, fs, name)
		if err != nil {
			return nil, err
		}
		if data == nil {
			return &efiSignatures{}, nil
		}
		if len(data) < 4 {
			return nil, fmt.Errorf("EFI variable %s is %d bytes, expected at least 4", name, len(data))
		}
		// efivarfs puts the 4-byte attributes in front of the data
		return parseEfiSignatureLists(data[4:])
	}
	var res securebootKeys
	var err error
	if res.pk, err = read("PK-" + efiGlobalVariable); err != nil {
		return nil, err
	}
	if res.kek, err = read("KEK-" + efiGlobalVariable); err != nil {
		return nil, err
	}
	if res.db, err = read("db-" + efiImageSecurityDatabase); err != nil {
		return nil, err
	}
	if res.dbx, err = read("dbx-" + efiImageSecurityDatabase); err != nil {
		return nil, err
	}
	return &res, nil
}

// errSecureBootKeysRefused is the refusal for the key databases, which only
// an administrator can read on Windows.
var errSecureBootKeysRefused = errors.New("reading the UEFI Secure Boot key databases requires administrator rights: Get-SecureBootUEFI was refused")

func fetchWindowsSecurebootKeys(conn shared.Connection) (*securebootKeys, error) {
	stdout, err := runSecurebootCmd(conn, powershell.Encode(windows.PSSecureBootKeys))
	if err != nil {
		return nil, err
	}
	keys, err := windows.ParseSecureBootKeys(strings.NewReader(stdout))
	if err != nil {
		return nil, err
	}
	return windowsSecurebootKeys(keys)
}

// windowsSecurebootKeys turns a parsed Windows reading into key databases.
func windowsSecurebootKeys(keys *windows.SecureBootKeys) (*securebootKeys, error) {
	switch {
	case keys.Refused:
		return nil, llx.Forbidden(errSecureBootKeysRefused)
	case keys.NotEfi:
		return &securebootKeys{}, nil
	case keys.Error != "":
		return nil, errors.New("failed to read the Secure Boot key databases: " + keys.Error)
	}
	read := func(name string) (*efiSignatures, error) {
		v, ok := keys.Variables[name]
		if !ok {
			return nil, fmt.Errorf("the Secure Boot key query did not report %s", name)
		}
		if v.Absent || v.Bytes == "" {
			return &efiSignatures{}, nil
		}
		data, err := base64.StdEncoding.DecodeString(v.Bytes)
		if err != nil {
			return nil, fmt.Errorf("cannot decode %s: %w", name, err)
		}
		return parseEfiSignatureLists(data)
	}
	var res securebootKeys
	var err error
	if res.pk, err = read("PK"); err != nil {
		return nil, err
	}
	if res.kek, err = read("KEK"); err != nil {
		return nil, err
	}
	if res.db, err = read("db"); err != nil {
		return nil, err
	}
	if res.dbx, err = read("dbx"); err != nil {
		return nil, err
	}
	return &res, nil
}

// EFI_CERT_X509_GUID and EFI_CERT_SHA256_GUID in their on-disk byte order:
// the first three fields of an EFI_GUID are little-endian.
var (
	efiCertX509GUID   = []byte{0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72}
	efiCertSHA256GUID = []byte{0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28}
)

// parseEfiSignatureLists reads the EFI_SIGNATURE_LIST structures of a key
// database (UEFI specification, section 32.4.1). Each list holds signatures
// of one type: X.509 certificates and SHA-256 hashes are kept, other types
// (RSA-2048 keys, SHA-1 and SHA-512 hashes, certificate hashes) are skipped.
// A list whose sizes run past the data is an error, since a truncated read
// would otherwise drop the entries after it.
func parseEfiSignatureLists(data []byte) (*efiSignatures, error) {
	res := &efiSignatures{}
	for off := 0; off < len(data); {
		if len(data)-off < 28 {
			return nil, fmt.Errorf("EFI signature list at offset %d is truncated", off)
		}
		sigType := data[off : off+16]
		listSize := int(binary.LittleEndian.Uint32(data[off+16:]))
		headerSize := int(binary.LittleEndian.Uint32(data[off+20:]))
		sigSize := int(binary.LittleEndian.Uint32(data[off+24:]))
		if listSize < 28 || listSize > len(data)-off || headerSize > listSize-28 || sigSize < 16 {
			return nil, fmt.Errorf("EFI signature list at offset %d has invalid sizes", off)
		}
		body := data[off+28+headerSize : off+listSize]
		if len(body)%sigSize != 0 {
			return nil, fmt.Errorf("EFI signature list at offset %d does not divide into signatures", off)
		}
		for i := 0; i < len(body); i += sigSize {
			// each EFI_SIGNATURE_DATA starts with the 16-byte owner GUID
			sig := body[i+16 : i+sigSize]
			switch {
			case bytes.Equal(sigType, efiCertX509GUID):
				res.certificates = append(res.certificates, sig)
			case bytes.Equal(sigType, efiCertSHA256GUID):
				res.sha256 = append(res.sha256, hex.EncodeToString(sig))
			}
		}
		off += listSize
	}
	return res, nil
}

// efiCertificatesPEM encodes DER certificates as one PEM bundle.
func efiCertificatesPEM(certs [][]byte) string {
	var b strings.Builder
	for _, der := range certs {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	return b.String()
}

// securebootCertificates parses the certificates of one key database, or
// marks field null when the platform reports none.
func (s *mqlMachineSecureboot) securebootCertificates(field *plugin.TValue[[]any], pick func(*securebootKeys) *efiSignatures) ([]any, error) {
	keys, err := s.fetchKeys()
	if err != nil {
		return nil, err
	}
	sigs := pick(keys)
	if sigs == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return certificatesFromPEM(s.MqlRuntime, efiCertificatesPEM(sigs.certificates))
}

func (s *mqlMachineSecureboot) platformKeys() ([]any, error) {
	return s.securebootCertificates(&s.PlatformKeys, func(k *securebootKeys) *efiSignatures { return k.pk })
}

func (s *mqlMachineSecureboot) keyExchangeKeys() ([]any, error) {
	return s.securebootCertificates(&s.KeyExchangeKeys, func(k *securebootKeys) *efiSignatures { return k.kek })
}

func (s *mqlMachineSecureboot) allowedCertificates() ([]any, error) {
	return s.securebootCertificates(&s.AllowedCertificates, func(k *securebootKeys) *efiSignatures { return k.db })
}

func (s *mqlMachineSecureboot) forbiddenCertificates() ([]any, error) {
	return s.securebootCertificates(&s.ForbiddenCertificates, func(k *securebootKeys) *efiSignatures { return k.dbx })
}

func (s *mqlMachineSecureboot) forbiddenHashes() ([]any, error) {
	keys, err := s.fetchKeys()
	if err != nil {
		return nil, err
	}
	if keys.dbx == nil {
		s.ForbiddenHashes.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res := make([]any, len(keys.dbx.sha256))
	for i, h := range keys.dbx.sha256 {
		res[i] = h
	}
	return res, nil
}
