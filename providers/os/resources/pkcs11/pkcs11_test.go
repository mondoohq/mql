// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package pkcs11

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: Debian 13 container, softhsm2 2.6.1-3, opensc 0.26.1-2, p11-kit
// 0.25, 2026-12-24. Two initialized tokens ("prod-signing", "legacy") and the
// uninitialized slot SoftHSM always offers. The files under testdata are the
// tools' standard output, unchanged.
func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	return string(b)
}

func TestParseModules(t *testing.T) {
	mods := ParseModules(fixture(t, "p11-kit-modules.txt"))
	assert.Equal(t, []Module{
		{Name: "p11-kit-trust", Path: "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so"},
		{Name: "opensc-pkcs11", Path: "/usr/lib/x86_64-linux-gnu/pkcs11/opensc-pkcs11.so"},
		{Name: "softhsm2", Path: "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"},
	}, mods)

	// Synthetic: no output; no target showed this.
	assert.Empty(t, ParseModules(""))
}

func TestIsNoSlots(t *testing.T) {
	// Measured: `pkcs11-tool --module opensc-pkcs11.so -L` in the container
	// above, which has no smart card reader: stderr "No slots.", exit code 1.
	assert.True(t, IsNoSlots("No slots.\n"))
	// Measured: the same tool with a library path that does not exist.
	assert.False(t, IsNoSlots("sc_dlopen failed: /nonexistent.so: cannot open shared object file: No such file or directory\nerror: Failed to load pkcs11 module\nAborting.\n"))
	assert.False(t, IsNoSlots(""))
}

func TestIsPinRejected(t *testing.T) {
	// Measured: `pkcs11-tool --login --pin env:<variable with a wrong PIN> -O`
	// against a SoftHSM 2.6.1 token, stderr.
	assert.True(t, IsPinRejected("error: PKCS11 function C_Login failed: rv = CKR_PIN_INCORRECT (0xa0)\nAborting.\n"))
	// Synthetic: a locked PIN, spelled as PKCS#11 names it; no target showed this.
	assert.True(t, IsPinRejected("error: PKCS11 function C_Login failed: rv = CKR_PIN_LOCKED (0xa4)\nAborting.\n"))
	// Measured: reading a sensitive attribute, which the tool only warns about.
	assert.False(t, IsPinRejected("warning: PKCS11 function C_GetAttributeValue(VALUE) failed: rv = CKR_ATTRIBUTE_SENSITIVE (0x11)\n"))
	assert.False(t, IsPinRejected(""))
}

func TestPinVariable(t *testing.T) {
	// Measured: the serial number of a SoftHSM 2.6.1 token.
	assert.Equal(t, "MONDOO_PKCS11_PIN_3C6847ABB52E516D", PinVariable("3c6847abb52e516d"))
	// Synthetic: a serial with characters a variable name cannot have, and a
	// token without a serial; no target showed these.
	assert.Equal(t, "MONDOO_PKCS11_PIN_AB_12_3", PinVariable(" ab-12/3 "))
	assert.Empty(t, PinVariable(""))
	assert.Empty(t, PinVariable("   "))
}

func TestParseInfo(t *testing.T) {
	assert.Equal(t, Info{
		CryptokiVersion:    "2.40",
		Manufacturer:       "SoftHSM",
		LibraryDescription: "Implementation of PKCS11",
		LibraryVersion:     "2.6",
	}, ParseInfo(fixture(t, "softhsm-info.txt")))

	// Measured: OpenSC's library in the same container, stdout of `-I`.
	assert.Equal(t, Info{
		CryptokiVersion:    "3.0",
		Manufacturer:       "OpenSC Project",
		LibraryDescription: "OpenSC smartcard framework",
		LibraryVersion:     "0.26",
	}, ParseInfo("Cryptoki version 3.0\nManufacturer     OpenSC Project\nLibrary          OpenSC smartcard framework (ver 0.26)\n"))

	// Synthetic: a library line without a version; no target showed this.
	assert.Equal(t, "Some Library", ParseInfo("Library          Some Library\n").LibraryDescription)
}

func TestParseSlots(t *testing.T) {
	slots := ParseSlots(fixture(t, "softhsm-slots.txt"))
	require.Len(t, slots, 3)

	prod := slots[0]
	assert.Equal(t, "0xebbf451", prod.ID)
	assert.True(t, prod.Initialized)
	assert.Equal(t, "prod-signing", prod.Label)
	assert.Equal(t, "SoftHSM project", prod.Manufacturer)
	assert.Equal(t, "SoftHSM v2", prod.Model)
	assert.Equal(t, "c68bddd98ebbf451", prod.Serial)
	assert.Equal(t, "2.6", prod.HardwareVersion)
	assert.Equal(t, "2.6", prod.FirmwareVersion)
	assert.Equal(t, int64(4), prod.PinMin)
	assert.Equal(t, int64(255), prod.PinMax)
	assert.Equal(t, []string{"login required", "rng", "token initialized", "PIN initialized", "other flags=0x20"}, prod.Flags)
	assert.True(t, prod.HasFlag("login required"))
	assert.False(t, prod.HasFlag("write protected"))
	assert.Equal(t, "pkcs11:model=SoftHSM%20v2;manufacturer=SoftHSM%20project;serial=c68bddd98ebbf451;token=prod-signing", prod.URI)

	assert.Equal(t, "legacy", slots[1].Label)
	assert.Equal(t, "0x6fc66bac", slots[1].ID)

	// the slot SoftHSM keeps for the next token: no label, not initialized
	assert.Equal(t, "0x2", slots[2].ID)
	assert.False(t, slots[2].Initialized)
	assert.Empty(t, slots[2].Label)

	// Synthetic: a reader slot without a token, as OpenSC prints it for an
	// empty smart card reader; no target showed this.
	withEmpty := "Available slots:\nSlot 0 (0x0): Reader A\n  (empty)\nSlot 1 (0x1): Reader B\n  token label        : card\n"
	got := ParseSlots(withEmpty)
	require.Len(t, got, 1)
	assert.Equal(t, "card", got[0].Label)
}

func TestParseObjects(t *testing.T) {
	// read without a login: the public objects of the token
	objs := ParseObjects(fixture(t, "softhsm-objects-prod.txt"))
	require.Len(t, objs, 4)

	rsa := objs[0]
	assert.Equal(t, "public key", rsa.Class)
	assert.Equal(t, "RSA", rsa.KeyType)
	assert.Equal(t, int64(3072), rsa.KeyBits)
	assert.Equal(t, "ca-key", rsa.Label)
	assert.Equal(t, "01", rsa.ID)
	assert.Equal(t, []string{"encrypt", "verify", "verifyRecover", "wrap"}, rsa.Usage)
	assert.Equal(t, []string{"local"}, rsa.Access)
	assert.Contains(t, rsa.URI, "object=ca-key;type=public")

	ec := objs[1]
	assert.Equal(t, "EC", ec.KeyType)
	assert.Equal(t, int64(384), ec.KeyBits)
	assert.Equal(t, "1.3.132.0.34", ec.CurveOID)
	assert.Equal(t, "tls-key", ec.Label)

	cert := objs[2]
	assert.Equal(t, "certificate", cert.Class)
	assert.Equal(t, "X.509 cert", cert.KeyType)
	assert.Equal(t, "CN=hsm-test", cert.Subject)
	assert.Equal(t, "5D0AF3333BD39EAF80C1CD4C0FAB5EC399F4E579", cert.Serial)
	assert.Equal(t, int64(0), cert.KeyBits)

	aes := objs[3]
	assert.Equal(t, "secret key", aes.Class)
	assert.Equal(t, "AES", aes.KeyType)
	assert.Equal(t, int64(256), aes.KeyBits) // "length 32" is in bytes
	assert.True(t, aes.HasAccess("never extractable"))
	assert.True(t, aes.HasAccess("sensitive"))

	// read with a login: private keys appear, and two keys without label or id
	legacy := ParseObjects(fixture(t, "softhsm-objects-legacy-login.txt"))
	require.Len(t, legacy, 4)
	priv := legacy[1]
	assert.Equal(t, "private key", priv.Class)
	assert.Equal(t, "RSA", priv.KeyType)
	assert.Equal(t, int64(0), priv.KeyBits) // the tool prints no size for a private key
	assert.True(t, priv.HasAccess("extractable"))
	assert.False(t, priv.HasAccess("never extractable"))
	assert.Equal(t, "DES3", legacy[2].KeyType)
	assert.Empty(t, legacy[2].Label)
	assert.Empty(t, legacy[2].ID)
	assert.Equal(t, legacy[2].URI, legacy[3].URI) // nothing in the output tells the two apart

	// Synthetic: no objects; no target showed this.
	assert.Empty(t, ParseObjects(""))
}

func TestParseMechanisms(t *testing.T) {
	mechs := ParseMechanisms(fixture(t, "softhsm-mechanisms.txt"))
	require.Len(t, mechs, 70)
	byName := map[string]Mechanism{}
	for _, m := range mechs {
		byName[m.Name] = m
	}
	assert.Equal(t, Mechanism{Name: "AES-CBC", HasKeySize: true, MinKeySize: 16, MaxKeySize: 32, Flags: []string{"encrypt", "decrypt", "wrap"}}, byName["AES-CBC"])
	assert.Equal(t, Mechanism{Name: "DES3-ECB", Flags: []string{"encrypt", "decrypt"}}, byName["DES3-ECB"])
	assert.Contains(t, byName, "DES-ECB")

	// A mechanism without a stated range has no key size entries, so a
	// filter on them matches only the mechanisms that state one.
	assert.Equal(t, map[string]any{"name": "AES-CBC", "minKeySize": int64(16), "maxKeySize": int64(32), "flags": []any{"encrypt", "decrypt", "wrap"}}, byName["AES-CBC"].Dict())
	assert.Equal(t, map[string]any{"name": "DES3-ECB", "flags": []any{"encrypt", "decrypt"}}, byName["DES3-ECB"].Dict())
}

func TestParseMechanismsKeySizeOfZero(t *testing.T) {
	// Synthetic: a range the token states as zero is a stated range, and a
	// number too large to read is none; no target showed either.
	mechs := ParseMechanisms("Supported mechanisms:\n  GENERIC-SECRET-KEY-GEN, keySize={0,0}, generate\n  X-BIG, keySize={1,99999999999999999999}, sign\n")
	require.Len(t, mechs, 2)
	assert.True(t, mechs[0].HasKeySize)
	assert.Equal(t, int64(0), mechs[0].Dict()["minKeySize"])
	assert.False(t, mechs[1].HasKeySize)
	assert.NotContains(t, mechs[1].Dict(), "minKeySize")
	assert.Equal(t, []string{"sign"}, mechs[1].Flags)
}
