// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/utils/syncx"
)

const (
	softhsmLib = "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"
	openscLib  = "/usr/lib/x86_64-linux-gnu/pkcs11/opensc-pkcs11.so"
)

func pkcs11Fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("pkcs11/testdata/" + name)
	require.NoError(t, err)
	return string(data)
}

func pkcs11Runtime(t *testing.T, commands map[string]*mock.Command) *plugin.Runtime {
	t.Helper()
	pf := &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}}
	conn, err := mock.New(0, &inventory.Asset{Platform: pf}, mock.WithData(&mock.TomlData{Commands: commands}))
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// softhsmCommands are the commands the resources run on a host with SoftHSM
// and OpenSC, with the output each one printed.
//
// Measured: Debian 13 container, softhsm2 2.6.1-3, opensc 0.26.1-2, p11-kit
// 0.25, two initialized tokens and one free slot, no smart card reader.
func softhsmCommands(t *testing.T) map[string]*mock.Command {
	soft := "pkcs11-tool --module '" + softhsmLib + "'"
	return map[string]*mock.Command{
		"p11-kit list-modules":        {Stdout: pkcs11Fixture(t, "p11-kit-modules.txt")},
		soft + " -I":                  {Stdout: pkcs11Fixture(t, "softhsm-info.txt")},
		soft + " -L":                  {Stdout: pkcs11Fixture(t, "softhsm-slots.txt")},
		soft + " --slot 0xebbf451 -O": {Stdout: pkcs11Fixture(t, "softhsm-objects-prod.txt")},
		soft + " --slot 0xebbf451 -M": {Stdout: pkcs11Fixture(t, "softhsm-mechanisms.txt")},
		// OpenSC's library finds no reader: it prints what it knows, says
		// "No slots." and exits with 1.
		"pkcs11-tool --module '" + openscLib + "' -L": {Stdout: "Available slots:\n", Stderr: "No slots.\n", ExitStatus: 1},
	}
}

func pkcs11ModuleByName(t *testing.T, rt *plugin.Runtime, name string) *mqlPkcs11Module {
	t.Helper()
	root, err := CreateResource(rt, "pkcs11", nil)
	require.NoError(t, err)
	modules := root.(*mqlPkcs11).GetModules()
	require.NoError(t, modules.Error)
	for _, m := range modules.Data {
		if mod := m.(*mqlPkcs11Module); mod.GetName().Data == name {
			return mod
		}
	}
	t.Fatalf("no module named %q", name)
	return nil
}

func TestPkcs11ModulesAndTokens(t *testing.T) {
	rt := pkcs11Runtime(t, softhsmCommands(t))

	root, err := CreateResource(rt, "pkcs11", nil)
	require.NoError(t, err)
	modules := root.(*mqlPkcs11).GetModules()
	require.NoError(t, modules.Error)
	names := []string{}
	for _, m := range modules.Data {
		names = append(names, m.(*mqlPkcs11Module).GetName().Data)
	}
	assert.Equal(t, []string{"p11-kit-trust", "opensc-pkcs11", "softhsm2"}, names)

	soft := pkcs11ModuleByName(t, rt, "softhsm2")
	assert.Equal(t, softhsmLib, soft.GetPath().Data)
	assert.Equal(t, "2.40", soft.GetCryptokiVersion().Data)
	assert.Equal(t, "SoftHSM", soft.GetManufacturer().Data)
	assert.Equal(t, "Implementation of PKCS11", soft.GetLibraryDescription().Data)
	assert.Equal(t, "2.6", soft.GetLibraryVersion().Data)

	tokens := soft.GetTokens()
	require.NoError(t, tokens.Error)
	require.Len(t, tokens.Data, 3)

	prod := tokens.Data[0].(*mqlPkcs11Token)
	assert.Equal(t, "0xebbf451", prod.GetSlotId().Data)
	assert.Equal(t, "prod-signing", prod.GetLabel().Data)
	assert.Equal(t, "c68bddd98ebbf451", prod.GetSerial().Data)
	assert.True(t, prod.GetInitialized().Data)
	assert.True(t, prod.GetLoginRequired().Data)
	assert.Equal(t, int64(4), prod.GetPinMinLength().Data)
	assert.Equal(t, int64(255), prod.GetPinMaxLength().Data)

	objects := prod.GetObjects()
	require.NoError(t, objects.Error)
	require.Len(t, objects.Data, 4)
	rsa := objects.Data[0].(*mqlPkcs11Object)
	assert.Equal(t, "public key", rsa.GetClass().Data)
	assert.Equal(t, "RSA", rsa.GetKeyType().Data)
	assert.Equal(t, int64(3072), rsa.GetKeyBits().Data)
	aes := objects.Data[3].(*mqlPkcs11Object)
	assert.Equal(t, "secret key", aes.GetClass().Data)
	assert.Equal(t, "AES", aes.GetKeyType().Data)
	assert.Equal(t, int64(256), aes.GetKeyBits().Data)

	mechanisms := prod.GetMechanisms()
	require.NoError(t, mechanisms.Error)
	require.Len(t, mechanisms.Data, 70)
	byName := map[string]map[string]any{}
	for _, m := range mechanisms.Data {
		entry := m.(map[string]any)
		byName[entry["name"].(string)] = entry
	}
	assert.Equal(t, int64(16), byName["AES-CBC"]["minKeySize"])
	assert.NotContains(t, byName["DES3-ECB"], "minKeySize")
}

func TestPkcs11UninitializedSlotRunsNoCommand(t *testing.T) {
	// The mock has no object or mechanism output for the free slot, so a
	// command for it would come back as an error.
	rt := pkcs11Runtime(t, softhsmCommands(t))
	tokens := pkcs11ModuleByName(t, rt, "softhsm2").GetTokens()
	require.NoError(t, tokens.Error)
	free := tokens.Data[2].(*mqlPkcs11Token)
	assert.False(t, free.GetInitialized().Data)

	objects := free.GetObjects()
	require.NoError(t, objects.Error)
	assert.Empty(t, objects.Data)
	mechanisms := free.GetMechanisms()
	require.NoError(t, mechanisms.Error)
	assert.Empty(t, mechanisms.Data)
}

func TestPkcs11LibraryWithoutSlots(t *testing.T) {
	rt := pkcs11Runtime(t, softhsmCommands(t))
	tokens := pkcs11ModuleByName(t, rt, "opensc-pkcs11").GetTokens()
	require.NoError(t, tokens.Error)
	assert.Empty(t, tokens.Data)
}

func TestPkcs11ToolsNotInstalled(t *testing.T) {
	// Measured: a plain Debian 13 container without p11-kit. The shell
	// answers with exit code 127, also for the tool's path in each sbin
	// directory the command is retried in.
	commands := map[string]*mock.Command{}
	for _, c := range sbinCommandCandidates("p11-kit list-modules") {
		commands[c] = &mock.Command{Stderr: "sh: 1: p11-kit: not found\n", ExitStatus: 127}
	}
	rt := pkcs11Runtime(t, commands)
	root, err := CreateResource(rt, "pkcs11", nil)
	require.NoError(t, err)
	modules := root.(*mqlPkcs11).GetModules()
	require.Error(t, modules.Error)
	assert.ErrorIs(t, modules.Error, llx.ErrNotFound)
	assert.ErrorContains(t, modules.Error, "p11-kit is not installed")
}

func TestPkcs11LibraryThatDoesNotLoad(t *testing.T) {
	// Measured: pkcs11-tool with a library path that does not exist, in the
	// SoftHSM container.
	const stderr = "sc_dlopen failed: /nonexistent.so: cannot open shared object file: No such file or directory\nerror: Failed to load pkcs11 module\nAborting.\n"
	rt := pkcs11Runtime(t, map[string]*mock.Command{
		"pkcs11-tool --module '/nonexistent.so' -L": {Stderr: stderr, ExitStatus: 1},
	})
	mod, err := NewResource(rt, "pkcs11.module", map[string]*llx.RawData{"path": llx.StringData("/nonexistent.so")})
	require.NoError(t, err)
	tokens := mod.(*mqlPkcs11Module).GetTokens()
	require.Error(t, tokens.Error)
	assert.ErrorContains(t, tokens.Error, "Failed to load pkcs11 module")
	assert.NotErrorIs(t, tokens.Error, llx.ErrNotFound)
}

func TestPkcs11ModulePathIsNotPassedToTheShellUnchecked(t *testing.T) {
	// Synthetic: paths that would change the command line. None may reach
	// the shell, so the mock holds no command at all.
	for _, path := range []string{"/tmp/my lib.so", "/tmp/x.so'; id; '", "/tmp/$(id).so", "/tmp/x.so`id`"} {
		rt := pkcs11Runtime(t, map[string]*mock.Command{})
		mod, err := NewResource(rt, "pkcs11.module", map[string]*llx.RawData{"path": llx.StringData(path)})
		require.NoError(t, err, path)
		tokens := mod.(*mqlPkcs11Module).GetTokens()
		require.Error(t, tokens.Error, path)
		assert.ErrorContains(t, tokens.Error, "characters that are not supported", path)
	}
}

const (
	legacyPinTest  = `test -n "${MONDOO_PKCS11_PIN_BEA5EFBD6FC66BAC}"`
	legacyLoggedIn = "pkcs11-tool --module '" + softhsmLib + "' --slot 0x6fc66bac --login --pin env:MONDOO_PKCS11_PIN_BEA5EFBD6FC66BAC -O"
)

func pkcs11Tokens(t *testing.T, rt *plugin.Runtime) (prod, legacy *mqlPkcs11Token) {
	t.Helper()
	tokens := pkcs11ModuleByName(t, rt, "softhsm2").GetTokens()
	require.NoError(t, tokens.Error)
	require.Len(t, tokens.Data, 3)
	return tokens.Data[0].(*mqlPkcs11Token), tokens.Data[1].(*mqlPkcs11Token)
}

func TestPkcs11LoginWithThePinOfTheHost(t *testing.T) {
	// Measured: the SoftHSM container with the variable of the `legacy`
	// token set to its user PIN. The mock has no output for that token
	// without a login, and none for the `prod` token with one, so a login
	// on the wrong token or a missing one fails the test.
	commands := softhsmCommands(t)
	commands[legacyPinTest] = &mock.Command{}
	commands[legacyLoggedIn] = &mock.Command{Stdout: pkcs11Fixture(t, "softhsm-objects-legacy-login.txt")}
	prod, legacy := pkcs11Tokens(t, pkcs11Runtime(t, commands))

	assert.True(t, legacy.GetPinProvided().Data)
	objects := legacy.GetObjects()
	require.NoError(t, objects.Error)
	require.Len(t, objects.Data, 4)
	private := objects.Data[1].(*mqlPkcs11Object)
	assert.Equal(t, "private key", private.GetClass().Data)
	assert.Equal(t, "old-key", private.GetLabel().Data)

	// The other token has no variable: it is read without a login.
	assert.False(t, prod.GetPinProvided().Data)
	objects = prod.GetObjects()
	require.NoError(t, objects.Error)
	assert.Len(t, objects.Data, 4)
}

func TestPkcs11LoginWithAWrongPin(t *testing.T) {
	// Measured: the same container with a wrong PIN in the variable.
	commands := softhsmCommands(t)
	commands[legacyPinTest] = &mock.Command{}
	commands[legacyLoggedIn] = &mock.Command{
		Stderr:     "error: PKCS11 function C_Login failed: rv = CKR_PIN_INCORRECT (0xa0)\nAborting.\n",
		ExitStatus: 1,
	}
	_, legacy := pkcs11Tokens(t, pkcs11Runtime(t, commands))

	assert.True(t, legacy.GetPinProvided().Data)
	objects := legacy.GetObjects()
	require.Error(t, objects.Error)
	assert.ErrorIs(t, objects.Error, llx.ErrUnauthenticated)
	assert.ErrorContains(t, objects.Error, "CKR_PIN_INCORRECT")
}

func TestPkcs11WithoutAPinVariable(t *testing.T) {
	// Measured: the container with no variable set, where `test -n` exits
	// with 1.
	commands := softhsmCommands(t)
	commands[legacyPinTest] = &mock.Command{ExitStatus: 1}
	prod, legacy := pkcs11Tokens(t, pkcs11Runtime(t, commands))
	assert.False(t, legacy.GetPinProvided().Data)
	assert.False(t, prod.GetPinProvided().Data)
	objects := prod.GetObjects()
	require.NoError(t, objects.Error)
	assert.Len(t, objects.Data, 4)
}
