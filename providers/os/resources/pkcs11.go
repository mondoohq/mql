// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/pkcs11"
	"go.mondoo.com/mql/types"
)

// validPkcs11Path matches the library paths that are passed to a shell
// command. It has no quote, space or shell metacharacter.
var validPkcs11Path = regexp.MustCompile(`^[A-Za-z0-9_./+@:=-]+$`)

// validPkcs11Slot matches a slot id as pkcs11-tool prints it.
var validPkcs11Slot = regexp.MustCompile(`^0x[0-9a-fA-F]+$`)

func (p *mqlPkcs11) id() (string, error) {
	return "pkcs11", nil
}

// runPkcs11Command runs one of the PKCS#11 tools and returns its standard
// output. A tool that is not installed is a not-found error that names it,
// and any other failure carries the tool's own message. A library without a
// slot is not a failure: the tool prints what it knows and exits with 1.
func runPkcs11Command(runtime *plugin.Runtime, tool string, args string) (string, error) {
	cmd, err := runSbinCommand(runtime, tool+" "+args)
	if err != nil {
		return "", err
	}
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return "", exit.Error
	}
	stderr := cmd.GetStderr().Data
	if isCommandNotFound(exit.Data, stderr) {
		return "", llx.NotFound(fmt.Errorf("%s is not installed", tool))
	}
	if exit.Data != 0 && pkcs11.IsPinRejected(stderr) {
		return "", llx.Unauthenticated(errors.New(tool + " could not log in to the token: " + strings.TrimSpace(stderr)))
	}
	if exit.Data != 0 && !pkcs11.IsNoSlots(stderr) {
		return "", errors.New(tool + " failed: " + strings.TrimSpace(stderr))
	}
	return cmd.GetStdout().Data, nil
}

func (p *mqlPkcs11) modules() ([]any, error) {
	out, err := runPkcs11Command(p.MqlRuntime, "p11-kit", "list-modules")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, m := range pkcs11.ParseModules(out) {
		if m.Path == "" {
			continue
		}
		r, err := CreateResource(p.MqlRuntime, "pkcs11.module", map[string]*llx.RawData{
			"__id": llx.StringData(m.Path),
			"path": llx.StringData(m.Path),
			"name": llx.StringData(m.Name),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

type mqlPkcs11ModuleInternal struct {
	lock     sync.Mutex
	info     *pkcs11.Info
	infoErr  error
	infoDone bool
}

func initPkcs11Module(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	raw := args["path"]
	if raw == nil {
		return nil, nil, errors.New("pkcs11.module needs the path of the library")
	}
	path, ok := raw.Value.(string)
	if !ok || path == "" {
		return nil, nil, errors.New("pkcs11.module needs the path of the library")
	}
	args["__id"] = llx.StringData(path)
	args["name"] = llx.StringData("")
	return args, nil, nil
}

// moduleArg is the quoted --module argument, or an error for a path that
// cannot be passed to a shell safely.
func (m *mqlPkcs11Module) moduleArg() (string, error) {
	path := m.Path.Data
	if !validPkcs11Path.MatchString(path) {
		return "", fmt.Errorf("pkcs11.module path %q has characters that are not supported", path)
	}
	return "--module '" + path + "'", nil
}

func (m *mqlPkcs11Module) fetchInfo() (*pkcs11.Info, error) {
	m.lock.Lock()
	defer m.lock.Unlock()
	if m.infoDone {
		return m.info, m.infoErr
	}
	m.infoDone = true
	arg, err := m.moduleArg()
	if err != nil {
		m.infoErr = err
		return nil, err
	}
	out, err := runPkcs11Command(m.MqlRuntime, "pkcs11-tool", arg+" -I")
	if err != nil {
		m.infoErr = err
		return nil, err
	}
	info := pkcs11.ParseInfo(out)
	m.info = &info
	return m.info, nil
}

func (m *mqlPkcs11Module) cryptokiVersion() (string, error) {
	info, err := m.fetchInfo()
	if err != nil {
		return "", err
	}
	return info.CryptokiVersion, nil
}

func (m *mqlPkcs11Module) manufacturer() (string, error) {
	info, err := m.fetchInfo()
	if err != nil {
		return "", err
	}
	return info.Manufacturer, nil
}

func (m *mqlPkcs11Module) libraryDescription() (string, error) {
	info, err := m.fetchInfo()
	if err != nil {
		return "", err
	}
	return info.LibraryDescription, nil
}

func (m *mqlPkcs11Module) libraryVersion() (string, error) {
	info, err := m.fetchInfo()
	if err != nil {
		return "", err
	}
	return info.LibraryVersion, nil
}

func (m *mqlPkcs11Module) tokens() ([]any, error) {
	arg, err := m.moduleArg()
	if err != nil {
		return nil, err
	}
	out, err := runPkcs11Command(m.MqlRuntime, "pkcs11-tool", arg+" -L")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, s := range pkcs11.ParseSlots(out) {
		r, err := CreateResource(m.MqlRuntime, "pkcs11.token", map[string]*llx.RawData{
			"__id":            llx.StringData(m.Path.Data + "/" + s.ID),
			"slotId":          llx.StringData(s.ID),
			"label":           llx.StringData(s.Label),
			"manufacturer":    llx.StringData(s.Manufacturer),
			"model":           llx.StringData(s.Model),
			"serial":          llx.StringData(s.Serial),
			"hardwareVersion": llx.StringData(s.HardwareVersion),
			"firmwareVersion": llx.StringData(s.FirmwareVersion),
			"initialized":     llx.BoolData(s.Initialized),
			"loginRequired":   llx.BoolData(s.HasFlag("login required")),
			"flags":           llx.ArrayData(stringsAsAny(s.Flags), types.String),
			"pinMinLength":    llx.IntData(s.PinMin),
			"pinMaxLength":    llx.IntData(s.PinMax),
			"uri":             llx.StringData(s.URI),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlPkcs11Token).moduleArg = arg
		res = append(res, r)
	}
	return res, nil
}

type mqlPkcs11TokenInternal struct {
	// moduleArg is the quoted --module argument of the token's library
	moduleArg string

	lock       sync.Mutex
	pinChecked bool
	// pinVar is the environment variable with the token's PIN, when set
	pinVar string
}

// slotArgs is the part of a pkcs11-tool command line that selects the token.
func (t *mqlPkcs11Token) slotArgs() (string, error) {
	if t.moduleArg == "" || !validPkcs11Slot.MatchString(t.SlotId.Data) {
		return "", errors.New("pkcs11.token is not attached to a module")
	}
	return t.moduleArg + " --slot " + t.SlotId.Data, nil
}

// pinVariable is the environment variable on the host that holds this
// token's user PIN, when the host has set one. The variable is only tested
// for a value: the PIN is never read, printed or put on a command line.
func (t *mqlPkcs11Token) pinVariable() (string, error) {
	t.lock.Lock()
	defer t.lock.Unlock()
	if t.pinChecked {
		return t.pinVar, nil
	}
	name := pkcs11.PinVariable(t.Serial.Data)
	if name != "" {
		cmd, err := runSbinCommand(t.MqlRuntime, `test -n "${`+name+`}"`)
		if err != nil {
			return "", err
		}
		exit := cmd.GetExitcode()
		if exit.Error != nil {
			return "", exit.Error
		}
		if exit.Data == 0 {
			t.pinVar = name
		}
	}
	t.pinChecked = true
	return t.pinVar, nil
}

func (t *mqlPkcs11Token) pinProvided() (bool, error) {
	if !t.Initialized.Data {
		return false, nil
	}
	name, err := t.pinVariable()
	return name != "", err
}

func (t *mqlPkcs11Token) mechanisms() ([]any, error) {
	if !t.Initialized.Data {
		return []any{}, nil
	}
	args, err := t.slotArgs()
	if err != nil {
		return nil, err
	}
	out, err := runPkcs11Command(t.MqlRuntime, "pkcs11-tool", args+" -M")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, m := range pkcs11.ParseMechanisms(out) {
		res = append(res, m.Dict())
	}
	return res, nil
}

func (t *mqlPkcs11Token) objects() ([]any, error) {
	if !t.Initialized.Data {
		return []any{}, nil
	}
	args, err := t.slotArgs()
	if err != nil {
		return nil, err
	}
	pinVar, err := t.pinVariable()
	if err != nil {
		return nil, err
	}
	if pinVar != "" {
		// env: makes the tool read the PIN from its own environment
		args += " --login --pin env:" + pinVar
	}
	out, err := runPkcs11Command(t.MqlRuntime, "pkcs11-tool", args+" -O")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for i, o := range pkcs11.ParseObjects(out) {
		// Two objects of a token can have the same class, label and id, so
		// the position in the listing is part of the identity.
		r, err := CreateResource(t.MqlRuntime, "pkcs11.object", map[string]*llx.RawData{
			"__id":         llx.StringData(t.__id + "/" + strconv.Itoa(i) + "/" + o.URI),
			"class":        llx.StringData(o.Class),
			"keyType":      llx.StringData(o.KeyType),
			"keyBits":      llx.IntData(o.KeyBits),
			"curveOid":     llx.StringData(o.CurveOID),
			"label":        llx.StringData(o.Label),
			"objectId":     llx.StringData(o.ID),
			"usage":        llx.ArrayData(stringsAsAny(o.Usage), types.String),
			"access":       llx.ArrayData(stringsAsAny(o.Access), types.String),
			"subject":      llx.StringData(o.Subject),
			"serialNumber": llx.StringData(o.Serial),
			"uri":          llx.StringData(o.URI),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}
