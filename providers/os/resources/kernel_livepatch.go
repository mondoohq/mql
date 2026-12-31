// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/types"
)

// =============================================================================
// kernel.livepatch — /sys/kernel/livepatch, the Canonical Livepatch client, and
// Oracle Ksplice
// =============================================================================

const (
	sysKernelDir       = "/sys/kernel"
	sysKernelLivepatch = "/sys/kernel/livepatch"

	// The Canonical Livepatch client ships only as a snap. It is called by its
	// full path because /snap/bin is not on the PATH of a non-login shell.
	canonicalLivepatchClient   = "/snap/bin/canonical-livepatch"
	canonicalLivepatchPrefix   = "lkp_Ubuntu_"
	livepatchProviderCanonical = "canonical-livepatch"
	livepatchProviderKlp       = "klp"

	// Ksplice predates the kernel's livepatch interface and does not use it. Its
	// updates are kernel modules named ksplice_<id>, each with a directory
	// whose stage file reads preparing, applied or reversed. It is
	// /sys/kernel/ksplice/<id>, or /sys/module/ksplice_<id>/ksplice for an update
	// built standalone, without the shared Ksplice core.
	sysKernelKsplice         = "/sys/kernel/ksplice"
	sysModule                = "/sys/module"
	kspliceModulePrefix      = "ksplice_"
	kspliceStageApplied      = "applied"
	kspliceStagePreparing    = "preparing"
	livepatchProviderKsplice = "ksplice"
)

// kspliceClients are the commands that print the effective kernel release, in
// the order they are tried: uptrack-uname of the Ksplice Uptrack client, then
// the ksplice command of the Ksplice Enhanced client.
var kspliceClients = []struct{ path, args string }{
	{"/usr/bin/uptrack-uname", "-r"},
	{"/usr/sbin/ksplice", "kernel uname -r"},
	{"/usr/bin/ksplice", "kernel uname -r"},
}

// kspliceClient returns the command that prints the effective kernel release,
// or "" when no Ksplice client is installed.
func kspliceClient(afs *afero.Afero) string {
	for _, c := range kspliceClients {
		if installed, _ := afs.Exists(c.path); installed {
			return c.path + " " + c.args
		}
	}
	return ""
}

type mqlKernelLivepatchInternal struct {
	lock         sync.Mutex
	clientLoaded bool
	client       *canonicalLivepatchReport
	clientErr    error
}

// kernelLivepatch is one live patch loaded into the running kernel. stateErr is
// set when enabled and transition could not be read.
type kernelLivepatch struct {
	name       string
	enabled    bool
	transition bool
	objects    []string
	stateErr   error
}

func (k *mqlKernel) livepatch() (*mqlKernelLivepatch, error) {
	conn, ok := k.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil, errors.New("kernel.livepatch requires a connection with a file system")
	}
	afs := &afero.Afero{Fs: conn.FileSystem()}

	patches, ok, err := readKernelLivepatches(afs)
	if err != nil {
		return nil, err
	}
	if ok {
		updates, err := readKspliceUpdates(afs)
		if err != nil {
			return nil, err
		}
		patches = append(patches, updates...)
	}

	args := map[string]*llx.RawData{
		"__id":     llx.StringData("kernel.livepatch"),
		"active":   llx.NilData,
		"provider": llx.NilData,
		"patches":  llx.NilData,
	}
	if ok {
		clientInstalled, _ := afs.Exists(canonicalLivepatchClient)

		list := make([]any, 0, len(patches))
		for _, p := range patches {
			enabled, transition := llx.BoolData(p.enabled), llx.BoolData(p.transition)
			if p.stateErr != nil {
				enabled = &llx.RawData{Type: types.Bool, Error: p.stateErr}
				transition = &llx.RawData{Type: types.Bool, Error: p.stateErr}
			}
			r, err := CreateResource(k.MqlRuntime, "kernel.livepatch.patch", map[string]*llx.RawData{
				"__id":       llx.StringData("kernel.livepatch.patch/" + p.name),
				"name":       llx.StringData(p.name),
				"enabled":    enabled,
				"transition": transition,
				"objects":    llx.ArrayData(stringsAsAnySlice(p.objects), types.String),
			})
			if err != nil {
				return nil, err
			}
			list = append(list, r)
		}
		args["active"] = livepatchActive(patches)
		args["provider"] = llx.StringData(livepatchProvider(patches, clientInstalled, kspliceClient(afs) != ""))
		args["patches"] = llx.ArrayData(list, types.Resource("kernel.livepatch.patch"))
	}

	r, err := CreateResource(k.MqlRuntime, "kernel.livepatch", args)
	if err != nil {
		return nil, err
	}
	return r.(*mqlKernelLivepatch), nil
}

// readKernelLivepatches lists the patches in /sys/kernel/livepatch. ok is false
// when /sys/kernel itself cannot be read, as in an image or filesystem scan,
// where the running kernel's state is unknown. A kernel without live patch
// support has /sys/kernel but no livepatch directory: ok, and no patches.
func readKernelLivepatches(afs *afero.Afero) ([]kernelLivepatch, bool, error) {
	if exists, err := afs.DirExists(sysKernelDir); err != nil || !exists {
		return nil, false, nil
	}

	entries, err := afs.ReadDir(sysKernelLivepatch)
	if err != nil {
		// the connection's virtual filesystem may not return *os.PathError,
		// so match the wrapped sentinel rather than using os.IsNotExist
		if errors.Is(err, fs.ErrNotExist) {
			return []kernelLivepatch{}, true, nil
		}
		return nil, false, err
	}

	patches := []kernelLivepatch{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := path.Join(sysKernelLivepatch, e.Name())
		p := kernelLivepatch{name: e.Name(), objects: []string{}}

		enabled, err := readSysfsBool(afs, path.Join(dir, "enabled"))
		if err != nil {
			return nil, false, err
		}
		p.enabled = enabled
		transition, err := readSysfsBool(afs, path.Join(dir, "transition"))
		if err != nil {
			return nil, false, err
		}
		p.transition = transition

		// Each patched object (vmlinux or a module) is a subdirectory; the
		// patch's own attributes are files.
		objects, err := afs.ReadDir(dir)
		if err != nil {
			return nil, false, err
		}
		for _, o := range objects {
			if o.IsDir() {
				p.objects = append(p.objects, o.Name())
			}
		}
		sort.Strings(p.objects)
		patches = append(patches, p)
	}
	sort.Slice(patches, func(i, j int) bool { return patches[i].name < patches[j].name })
	return patches, true, nil
}

// readKspliceUpdates lists the Ksplice updates of the running kernel as live
// patches, named after their kernel module. An update is enabled once its
// stage is applied, and in transition while it is loaded but not yet applied.
// A reversed update, or one without a stage, is neither. Only root may read a
// stage, so an update whose stage cannot be read is listed with stateErr set.
// A kernel that never loaded a Ksplice update has neither layout: no updates.
func readKspliceUpdates(afs *afero.Afero) ([]kernelLivepatch, error) {
	// the directory of each update by its id
	dirs := map[string]string{}

	modules, err := afs.ReadDir(sysModule)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, m := range modules {
		id, ok := strings.CutPrefix(m.Name(), kspliceModulePrefix)
		if !ok {
			continue
		}
		dir := path.Join(sysModule, m.Name(), "ksplice")
		exists, err := afs.DirExists(dir)
		if err != nil {
			return nil, err
		}
		if exists {
			dirs[id] = dir
		}
	}

	entries, err := afs.ReadDir(sysKernelKsplice)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			dirs[e.Name()] = path.Join(sysKernelKsplice, e.Name())
		}
	}

	updates := []kernelLivepatch{}
	for id, dir := range dirs {
		u := kernelLivepatch{name: kspliceModulePrefix + id, objects: []string{}}
		stage, err := afs.ReadFile(path.Join(dir, "stage"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			u.stateErr = classifyFsError(err)
		}
		switch strings.TrimSpace(string(stage)) {
		case kspliceStageApplied:
			u.enabled = true
		case kspliceStagePreparing:
			u.transition = true
		}
		updates = append(updates, u)
	}
	sort.Slice(updates, func(i, j int) bool { return updates[i].name < updates[j].name })
	return updates, nil
}

// livepatchActive reports whether any patch is enabled. When none is known to
// be, but the state of one could not be read, the answer is that error.
func livepatchActive(patches []kernelLivepatch) *llx.RawData {
	var stateErr error
	for _, p := range patches {
		if p.enabled {
			return llx.BoolData(true)
		}
		if stateErr == nil {
			stateErr = p.stateErr
		}
	}
	if stateErr != nil {
		return &llx.RawData{Type: types.Bool, Error: stateErr}
	}
	return llx.BoolData(false)
}

// readSysfsBool reads a sysfs attribute holding 0 or 1.
func readSysfsBool(afs *afero.Afero, p string) (bool, error) {
	data, err := afs.ReadFile(p)
	if err != nil {
		return false, err
	}
	switch strings.TrimSpace(string(data)) {
	case "1":
		return true, nil
	case "0":
		return false, nil
	default:
		return false, fmt.Errorf("unexpected value %q in %s", strings.TrimSpace(string(data)), p)
	}
}

// livepatchProvider names the tool behind the live patches. Canonical's patch
// modules are named lkp_Ubuntu_<kernel>_<patch version>, for example
// lkp_Ubuntu_6_8_0_1047_50_aws_121, and Ksplice's ksplice_<id>.
func livepatchProvider(patches []kernelLivepatch, canonicalClientInstalled, kspliceClientInstalled bool) string {
	if canonicalClientInstalled {
		return livepatchProviderCanonical
	}
	for _, p := range patches {
		if strings.HasPrefix(p.name, canonicalLivepatchPrefix) {
			return livepatchProviderCanonical
		}
	}
	if kspliceClientInstalled {
		return livepatchProviderKsplice
	}
	for _, p := range patches {
		if strings.HasPrefix(p.name, kspliceModulePrefix) {
			return livepatchProviderKsplice
		}
	}
	if len(patches) > 0 {
		return livepatchProviderKlp
	}
	return ""
}

// initKernelLivepatch makes `kernel.livepatch` queried by its own path resolve
// to the resource kernel.livepatch() builds, instead of an empty one.
func initKernelLivepatch(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if _, ok := args["__id"]; ok {
		return args, nil, nil
	}
	k, err := CreateResource(runtime, "kernel", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	lp := k.(*mqlKernel).GetLivepatch()
	if lp.Error != nil {
		return nil, nil, lp.Error
	}
	return args, lp.Data, nil
}

func (l *mqlKernelLivepatch) id() (string, error) {
	return "kernel.livepatch", nil
}

func (p *mqlKernelLivepatchPatch) id() (string, error) {
	return "kernel.livepatch.patch/" + p.Name.Data, nil
}

// canonicalLivepatchReport is what the Canonical Livepatch client reports on
// the running kernel.
type canonicalLivepatchReport struct {
	version string
	state   string
	cves    []string
}

// canonicalLivepatchStatus mirrors `canonical-livepatch status --format json`.
type canonicalLivepatchStatus struct {
	Status []struct {
		Kernel    string `json:"Kernel"`
		Running   bool   `json:"Running"`
		Livepatch struct {
			State   string `json:"State"`
			Version string `json:"Version"`
			Fixes   []struct {
				Name    string `json:"Name"`
				Patched bool   `json:"Patched"`
			} `json:"Fixes"`
		} `json:"Livepatch"`
	} `json:"Status"`
}

// parseCanonicalLivepatchStatus returns the report for the running kernel, or
// nil when the output carries no entry for it.
func parseCanonicalLivepatchStatus(data []byte) (*canonicalLivepatchReport, error) {
	var status canonicalLivepatchStatus
	if err := json.Unmarshal(data, &status); err != nil {
		return nil, err
	}
	for _, s := range status.Status {
		if !s.Running {
			continue
		}
		report := &canonicalLivepatchReport{
			version: s.Livepatch.Version,
			state:   s.Livepatch.State,
			cves:    []string{},
		}
		for _, fix := range s.Livepatch.Fixes {
			if fix.Patched && fix.Name != "" {
				report.cves = append(report.cves, strings.ToUpper(fix.Name))
			}
		}
		return report, nil
	}
	return nil, nil
}

// canonicalClient runs the Canonical Livepatch client once per resource. A nil
// report means no client reports on the running kernel: it is not installed,
// not enabled, or has no entry for the running kernel.
func (l *mqlKernelLivepatch) canonicalClient() (*canonicalLivepatchReport, error) {
	l.lock.Lock()
	defer l.lock.Unlock()
	if l.clientLoaded {
		return l.client, l.clientErr
	}
	l.clientLoaded = true
	l.client, l.clientErr = l.loadCanonicalClient()
	return l.client, l.clientErr
}

func (l *mqlKernelLivepatch) loadCanonicalClient() (*canonicalLivepatchReport, error) {
	conn, ok := l.MqlRuntime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil, nil
	}
	if installed, _ := (&afero.Afero{Fs: conn.FileSystem()}).Exists(canonicalLivepatchClient); !installed {
		return nil, nil
	}

	o, err := CreateResource(l.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData(canonicalLivepatchClient + " status --format json"),
	})
	if err != nil {
		return nil, err
	}
	cmd := o.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return nil, exit.Error
	}
	if exit.Data != 0 {
		out := strings.TrimSpace(cmd.GetStdout().Data + " " + cmd.GetStderr().Data)
		// An installed client that was never enabled, or was disabled, reports
		// nothing about the kernel. Its patches may still be loaded.
		if strings.Contains(out, "Machine is not enabled") {
			log.Debug().Msg("kernel.livepatch> the Canonical Livepatch client is not enabled")
			return nil, nil
		}
		return nil, fmt.Errorf("canonical-livepatch status failed with exit code %d: %s", exit.Data, out)
	}

	report, err := parseCanonicalLivepatchStatus([]byte(cmd.GetStdout().Data))
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("could not parse canonical-livepatch status: %w", err))
	}
	return report, nil
}

func (l *mqlKernelLivepatch) version() (string, error) {
	report, err := l.canonicalClient()
	if err != nil {
		return "", err
	}
	// the client reports an empty version when no patch applies
	if report == nil || report.version == "" {
		l.Version.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return report.version, nil
}

func (l *mqlKernelLivepatch) state() (string, error) {
	report, err := l.canonicalClient()
	if err != nil {
		return "", err
	}
	if report == nil {
		l.State.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return report.state, nil
}

func (l *mqlKernelLivepatch) cves() ([]any, error) {
	report, err := l.canonicalClient()
	if err != nil {
		return nil, err
	}
	if report == nil {
		l.Cves.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return stringsAsAnySlice(report.cves), nil
}

// effectiveVersion asks the Ksplice client which kernel release the running
// kernel is patched up to. Ksplice leaves uname unchanged, so this is the only
// place the release shows.
func (l *mqlKernelLivepatch) effectiveVersion() (string, error) {
	null := func() (string, error) {
		l.EffectiveVersion.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	conn, ok := l.MqlRuntime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return null()
	}
	client := kspliceClient(&afero.Afero{Fs: conn.FileSystem()})
	if client == "" {
		return null()
	}

	o, err := CreateResource(l.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData(client),
	})
	if err != nil {
		return "", err
	}
	cmd := o.(*mqlCommand)
	exit := cmd.waitExitcode()
	if exit.Error != nil {
		return "", exit.Error
	}
	if exit.Data != 0 {
		out := strings.TrimSpace(cmd.GetStdout().Data + " " + cmd.GetStderr().Data)
		return "", fmt.Errorf("%s failed with exit code %d: %s", client, exit.Data, out)
	}
	version := parseKspliceEffectiveVersion(cmd.GetStdout().Data)
	if version == "" {
		return null()
	}
	return version, nil
}

// parseKspliceEffectiveVersion returns the kernel release from the output of
// `uptrack-uname -r` or `ksplice kernel uname -r`: the last non-empty line, so
// a notice the client prints first is not taken for the release.
func parseKspliceEffectiveVersion(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}
