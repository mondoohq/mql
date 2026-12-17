// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/packages"
	"go.mondoo.com/mql/providers/os/resources/powershell"
	"go.mondoo.com/mql/providers/os/resources/windows"
)

// runWindowsPowerShell runs a PowerShell script on the target and returns its
// standard output.
//
// A non-zero exit is an error carrying the script's own stderr, never an empty
// result. Every caller reads a security setting, and a setting that could not
// be read has to fail the check rather than resolve to whatever value the zero
// value happens to be: "no listener is configured" and "the listener
// configuration could not be read" satisfy an audit identically, and only one
// of them should.
func runWindowsPowerShell(runtime *plugin.Runtime, script, what string) (io.Reader, error) {
	conn, ok := runtime.Connection.(shared.Connection)
	if !ok {
		return nil, errors.New("failed to " + what + ": this connection type is not supported")
	}
	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil, errors.New("failed to " + what + ": this connection cannot run commands")
	}

	executedCmd, err := conn.RunCommand(powershell.Encode(script))
	if err != nil {
		return nil, err
	}
	if executedCmd.ExitStatus != 0 {
		stderr, err := io.ReadAll(executedCmd.Stderr)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("failed to " + what + ": " + strings.TrimSpace(string(stderr)))
	}
	return executedCmd.Stdout, nil
}

// initWindowsSingletonChild fills in a singleton sub-resource that is reached
// by a dotted path which is also its own registered resource name.
//
// The field `config` on `windows.update` and the resource
// `windows.update.config` occupy the same path. The compiler resolves the
// longest matching resource name before it considers a field, so the dotted
// path instantiates the sub-resource directly and the parent's accessor never
// runs. Its plain schema fields are populated only by the parent, so every one
// stays unset and reports "provider returned no data and no error".
//
// Worse, the husk is created with the same __id the parent would use, so it
// also occupies the runtime cache entry for the real resource: a query that
// mixes the dotted and the block form resolves the husk first and the block
// form then reads the husk's unset fields as null.
//
// Delegating to the parent's accessor fills the resource in. The block form
// `windows.update { config { ... } }` binds the field instead of resolving a
// resource name and was never affected. When the resource is created normally
// by the parent it carries an __id, and this is a no-op.
func initWindowsSingletonChild[T plugin.Resource](
	runtime *plugin.Runtime,
	args map[string]*llx.RawData,
	parentName string,
	get func(plugin.Resource) *plugin.TValue[T],
) (map[string]*llx.RawData, plugin.Resource, error) {
	if _, ok := args["__id"]; ok {
		return args, nil, nil
	}
	parent, err := CreateResource(runtime, parentName, map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	v := get(parent)
	if v.Error != nil {
		return nil, nil, v.Error
	}
	return args, v.Data, nil
}

func (s *mqlWindows) computerInfo() (map[string]any, error) {
	conn := s.MqlRuntime.Connection.(shared.Connection)

	// Behind MONDOO_WINDOWS_NATIVE on a local Windows scan: the keys
	// Get-ComputerInfo reports that can be read without PowerShell (registry,
	// Win32 APIs, in-process WMI). On any error, Get-ComputerInfo as before.
	if shared.WindowsNative(conn) {
		done := shared.NativeCall("computerinfo")
		info, err := windows.NativeComputerInfo()
		done(err)
		if err == nil {
			return info, nil
		}
		shared.NativeFallback("computerinfo", err)
		log.Debug().Err(err).Msg("could not read computer info natively, falling back to PowerShell")
	}

	cmd := windows.PSGetComputerInfo

	// encode the powershell command
	encodedCmd := powershell.Encode(cmd)
	executedCmd, err := conn.RunCommand(encodedCmd)
	if err != nil {
		return nil, err
	}

	// If the exit code is not 0, then we got an error and we should read stderr for details
	if executedCmd.ExitStatus != 0 {
		stderr, err := io.ReadAll(executedCmd.Stderr)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("failed to retrieve computer info: " + string(stderr))
	}

	parsedInfo, err := windows.ParseComputerInfo(executedCmd.Stdout)
	if err != nil {
		return nil, err
	}

	// If we have no error but OsProductType is nil, we need to run a custom command to get the info
	// For reference, see https://github.com/mondoohq/mql/pull/4520
	if parsedInfo["OsProductType"] == nil {
		executedCmd, err := conn.RunCommand(powershell.Encode(windows.PSGetComputerInfoCustom))
		if err != nil {
			return nil, err
		}
		if executedCmd.ExitStatus != 0 {
			stderr, err := io.ReadAll(executedCmd.Stderr)
			if err != nil {
				return nil, err
			}
			return nil, errors.New("failed to retrieve computer info: " + string(stderr))
		}
		parsedInfo, err = windows.ParseCustomComputerInfo(executedCmd.Stdout)
		if err != nil {
			return nil, err
		}
	}

	return parsedInfo, nil
}

func (wh *mqlWindowsHotfix) id() (string, error) {
	return wh.HotfixId.Data, nil
}

func initWindowsHotfix(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}

	nameRaw := args["hotfixId"]
	if nameRaw == nil {
		return args, nil, nil
	}

	name, ok := nameRaw.Value.(string)
	if !ok {
		return args, nil, nil
	}

	obj, err := NewResource(runtime, "windows", nil)
	if err != nil {
		return nil, nil, err
	}
	winResource := obj.(*mqlWindows)

	hotfixes := winResource.GetHotfixes()
	if hotfixes.Error != nil {
		return nil, nil, hotfixes.Error
	}

	for i := range hotfixes.Data {
		hf := hotfixes.Data[i].(*mqlWindowsHotfix)
		if hf.HotfixId.Data == name {
			return nil, hf, nil
		}
	}

	return nil, nil, llx.NotFound(fmt.Errorf("windows.hotfix %q not found: Get-HotFix lists no hotfix with that id", name))
}

// mqlWindowsInternal backs the windows resource's Go-only state: nothing
// here is an MQL field, so it never appears in the .lr schema.
type mqlWindowsInternal struct {
	lock sync.Mutex

	// hotfixesRaw is the same Get-HotFix outcome hotfixes() below parses,
	// kept here (alongside the windows.hotfix resources hotfixes() returns)
	// so packages.list (WinPkgManager.List, via packages.go's
	// injectWindowsHotfixes) can reuse it directly instead of running
	// Get-HotFix a second time. It is read raw, never by converting the
	// windows.hotfix resources: those set installedOn from
	// hf.InstalledOnTime() alone, the unadjusted epoch instant, while
	// packages.list needs installedOnDate's local-midnight adjustment
	// (windows_packages.go) to keep a package's install date from shifting a
	// day on any host east of UTC.
	//
	// hotfixesRawSet distinguishes "hotfixes() has not run on this runtime"
	// from "hotfixes() ran and found zero hotfixes": GetHotfixes()'s field
	// cache can be answered from a recording without hotfixes() ever running
	// (see createWindows's early return when runtime.HasRecording), and an
	// unpopulated slice must not be mistaken for a genuine empty result.
	hotfixesRaw    []packages.PowershellWinHotFix
	hotfixesRawSet bool

	// optionalFeatureLookups holds the outcome of every
	// windows.optionalFeature(name: …) lookup on this runtime, keyed by the
	// exact name. The resource's init runs on every lookup, before the
	// resource cache is consulted, so without it each check that reads the
	// same feature (a benchmark reads SMB1Protocol from several checks and
	// filters) started Get-WindowsOptionalFeature again. optionalFeatureLock
	// guards only the map; each entry has its own lock, held while its query
	// runs, so concurrent lookups of one name wait for the first while other
	// names and the hotfix state behind lock are not held up.
	optionalFeatureLock    sync.Mutex
	optionalFeatureLookups map[string]*optionalFeatureEntry
}

// optionalFeatureEntry is the cache slot for one feature name.
type optionalFeatureEntry struct {
	mu     sync.Mutex
	done   bool
	lookup optionalFeatureLookup
}

// optionalFeatureLookup is one cached windows.optionalFeature(name: …)
// outcome: the feature's fields, or notFound when the query succeeded and the
// image has no feature of that exact name. A query that fails (an error
// running it, a non-zero exit, output that does not parse) is not cached, so
// a transient failure does not stick for the rest of the scan.
type optionalFeatureLookup struct {
	feature  windows.WindowsOptionalFeature
	notFound bool
}

func (w *mqlWindows) hotfixes() ([]any, error) {
	conn := w.MqlRuntime.Connection.(shared.Connection)

	// query hotfixes
	encodedCmd := powershell.Encode(packages.WINDOWS_QUERY_HOTFIXES)
	executedCmd, err := conn.RunCommand(encodedCmd)
	if err != nil {
		return nil, err
	}

	if executedCmd.ExitStatus != 0 {
		stderr, err := io.ReadAll(executedCmd.Stderr)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("failed to retrieve hotfixes: " + string(stderr))
	}

	hotfixes, err := packages.ParseWindowsHotfixes(executedCmd.Stdout)
	if err != nil {
		return nil, err
	}

	// Stash the raw parsed slice for packages.list to reuse (see
	// mqlWindowsInternal.hotfixesRaw), before any MQL conversion below.
	w.lock.Lock()
	w.hotfixesRaw = hotfixes
	w.hotfixesRawSet = true
	w.lock.Unlock()

	// convert hotfixes to MQL resource
	mqlHotFixes := make([]any, len(hotfixes))
	for i, hf := range hotfixes {
		mqlHotfix, err := CreateResource(w.MqlRuntime, "windows.hotfix", map[string]*llx.RawData{
			"hotfixId":    llx.StringData(hf.HotFixId),
			"caption":     llx.StringData(hf.Caption),
			"description": llx.StringData(hf.Description),
			"installedOn": llx.TimeDataPtr(hf.InstalledOnTime()),
			"installedBy": llx.StringData(hf.InstalledBy),
		})
		if err != nil {
			return nil, err
		}

		mqlHotFixes[i] = mqlHotfix
	}

	return mqlHotFixes, nil
}

// rawHotfixes returns the Get-HotFix outcome hotfixes() last parsed on this
// runtime, and whether hotfixes() has actually run here. See
// mqlWindowsInternal.hotfixesRawSet for why the two are distinguished: a
// caller (packages.go's injectWindowsHotfixes) must treat "not set" as "go
// run the query yourself," never as "this host has no hotfixes."
func (w *mqlWindows) rawHotfixes() ([]packages.PowershellWinHotFix, bool) {
	w.lock.Lock()
	defer w.lock.Unlock()
	return w.hotfixesRaw, w.hotfixesRawSet
}

func (wh *mqlWindowsServerFeature) id() (string, error) {
	return wh.Path.Data, nil
}

func initWindowsServerFeature(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}

	nameRaw := args["name"]
	if nameRaw == nil {
		return args, nil, nil
	}

	name, ok := nameRaw.Value.(string)
	if !ok {
		return args, nil, nil
	}

	if conn, ok := runtime.Connection.(shared.Connection); ok && isWindowsWorkstation(conn) {
		return nil, nil, llx.NotApplicable(fmt.Errorf("windows.serverFeature %q: server roles and features exist only on Windows Server", name))
	}

	obj, err := NewResource(runtime, "windows", nil)
	if err != nil {
		return nil, nil, err
	}
	winResource := obj.(*mqlWindows)

	features := winResource.GetServerFeatures()
	if features.Error != nil {
		return nil, nil, features.Error
	}

	names := make([]string, 0, len(features.Data))
	for i := range features.Data {
		hf := features.Data[i].(*mqlWindowsServerFeature)
		if hf.Name.Data == name {
			return nil, hf, nil
		}
		names = append(names, hf.Name.Data)
	}

	msg := fmt.Sprintf("windows.serverFeature %q not found: Get-WindowsFeature lists no feature with that name", name)
	if suggestion := closestName(name, names); suggestion != "" {
		msg += fmt.Sprintf("; did you mean %q?", suggestion)
	}
	return nil, nil, llx.NotFound(errors.New(msg))
}

// closestName returns the one name in names nearest to want, compared without
// regard to case, when it is at most two edits away. It returns "" when no
// name is that close or when two names tie, so a suggestion is only made when
// it is unambiguous.
func closestName(want string, names []string) string {
	const maxDistance = 2
	want = strings.ToLower(want)
	best, bestDistance, tie := "", maxDistance+1, false
	for _, name := range names {
		d := editDistance(want, strings.ToLower(name))
		switch {
		case d < bestDistance:
			best, bestDistance, tie = name, d, false
		case d == bestDistance && name != best:
			tie = true
		}
	}
	if tie || bestDistance > maxDistance {
		return ""
	}
	return best
}

// editDistance is the Levenshtein distance between a and b, counted in runes.
func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(rb)]
}

// isWindowsWorkstation reports whether the platform detector identified the
// asset as a Windows client edition (ProductType WinNT, product-type "1").
// Server editions report "3" (ServerNT) or "2" (LanmanNT, domain controller).
// An absent label means the edition is unknown, which is not a workstation.
func isWindowsWorkstation(conn shared.Connection) bool {
	asset := conn.Asset()
	if asset == nil || asset.Platform == nil {
		return false
	}
	return asset.Platform.Labels["windows.mondoo.com/product-type"] == "1"
}

func (w *mqlWindows) serverFeatures() ([]any, error) {
	conn := w.MqlRuntime.Connection.(shared.Connection)

	// Server roles and features exist only on Windows Server. Client editions
	// do not ship the ServerManager module, so Get-WindowsFeature is not a
	// command there; a client has no server features rather than an error.
	if isWindowsWorkstation(conn) {
		return []any{}, nil
	}

	// query features
	encodedCmd := powershell.Encode(windows.QUERY_FEATURES)
	executedCmd, err := conn.RunCommand(encodedCmd)
	if err != nil {
		return nil, err
	}

	if executedCmd.ExitStatus != 0 {
		stderr, err := io.ReadAll(executedCmd.Stderr)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("failed to retrieve features: " + string(stderr))
	}

	features, err := windows.ParseWindowsFeatures(executedCmd.Stdout)
	if err != nil {
		return nil, err
	}

	// convert features to MQL resource
	mqlFeatures := make([]any, len(features))
	for i, feature := range features {

		mqlFeature, err := CreateResource(w.MqlRuntime, "windows.serverFeature", map[string]*llx.RawData{
			"path":         llx.StringData(feature.Path),
			"name":         llx.StringData(feature.Name),
			"displayName":  llx.StringData(feature.DisplayName),
			"description":  llx.StringData(feature.Description),
			"installed":    llx.BoolData(feature.Installed),
			"installState": llx.IntData(feature.InstallState),
		})
		if err != nil {
			return nil, err
		}

		mqlFeatures[i] = mqlFeature
	}

	return mqlFeatures, nil
}

func (wh *mqlWindowsOptionalFeature) id() (string, error) {
	return wh.Name.Data, nil
}

func initWindowsOptionalFeature(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}

	nameRaw := args["name"]
	if nameRaw == nil {
		return args, nil, nil
	}

	name, ok := nameRaw.Value.(string)
	if !ok {
		return args, nil, nil
	}

	conn, ok := runtime.Connection.(shared.Connection)
	if !ok {
		return args, nil, nil
	}

	obj, err := NewResource(runtime, "windows", nil)
	if err != nil {
		return nil, nil, err
	}
	lookup, err := obj.(*mqlWindows).lookupOptionalFeature(conn, name)
	if err != nil {
		return nil, nil, err
	}
	if lookup.notFound {
		return nil, nil, optionalFeatureNotFound(name)
	}

	feature := lookup.feature
	return map[string]*llx.RawData{
		"name":        llx.StringData(feature.Name),
		"displayName": llx.StringData(feature.DisplayName),
		"description": llx.StringData(feature.Description),
		"enabled":     llx.BoolData(feature.Enabled),
		"state":       llx.IntData(feature.State),
	}, nil, nil
}

// lookupOptionalFeature runs the targeted query for one feature name once per
// runtime and remembers the outcome (see optionalFeatureLookups). Concurrent
// lookups of the same name wait for the first instead of querying again;
// lookups of different names run concurrently.
func (w *mqlWindows) lookupOptionalFeature(conn shared.Connection, name string) (optionalFeatureLookup, error) {
	w.optionalFeatureLock.Lock()
	if w.optionalFeatureLookups == nil {
		w.optionalFeatureLookups = map[string]*optionalFeatureEntry{}
	}
	e, ok := w.optionalFeatureLookups[name]
	if !ok {
		e = &optionalFeatureEntry{}
		w.optionalFeatureLookups[name] = e
	}
	w.optionalFeatureLock.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.done {
		return e.lookup, nil
	}
	lookup, err := w.queryOptionalFeature(conn, name)
	if err != nil {
		// not cached: a transient failure does not stick for the scan
		return optionalFeatureLookup{}, err
	}
	e.lookup, e.done = lookup, true
	return lookup, nil
}

// queryOptionalFeature runs the query for one feature name.
func (w *mqlWindows) queryOptionalFeature(conn shared.Connection, name string) (optionalFeatureLookup, error) {
	if shared.WindowsNative(conn) {
		done := shared.NativeCall("optional-feature")
		feature, found, err := windows.NativeOptionalFeature(name)
		done(err)
		if err == nil {
			lookup := optionalFeatureLookup{feature: feature, notFound: !found}
			return lookup, nil
		}
		shared.NativeFallback("optional-feature", err)
		log.Debug().Err(err).Str("feature", name).Msg("native DISM lookup failed, falling back to PowerShell")
	}

	executedCmd, err := conn.RunCommand(powershell.Encode(windows.OptionalFeatureQuery(name)))
	if err != nil {
		return optionalFeatureLookup{}, err
	}

	// An unknown name exits 0 with no output. A non-zero exit is a query that
	// failed (no elevation, a DISM error), not an absent feature: it is
	// reported, and not cached as not found.
	if executedCmd.ExitStatus != 0 {
		var stderr []byte
		if executedCmd.Stderr != nil {
			stderr, _ = io.ReadAll(executedCmd.Stderr)
		}
		msg := powershellErrorMessage(string(powershell.DecodeCLIXML(stderr)))
		if msg == "" {
			return optionalFeatureLookup{}, fmt.Errorf("could not query optional feature %s: exit status %d", name, executedCmd.ExitStatus)
		}
		return optionalFeatureLookup{}, fmt.Errorf("could not query optional feature %s: %s", name, msg)
	}

	features, err := windows.ParseWindowsOptionalFeatures(executedCmd.Stdout)
	if err != nil {
		return optionalFeatureLookup{}, err
	}
	// DISM treats `*`/`?` in -FeatureName as wildcards, so a wildcard-ish name
	// can return more than one feature (or none matching exactly); require an
	// exact name match; any other outcome is a not-found lookup.
	for i := range features {
		if features[i].Name == name {
			return optionalFeatureLookup{feature: features[i]}, nil
		}
	}
	return optionalFeatureLookup{notFound: true}, nil
}

// optionalFeatureDetails carries the display name and description of every
// feature in one enumeration. DISM only reports those for a named feature, so
// they cost an extra image query — one for the whole enumeration, taken the
// first time a query actually asks for them.
type optionalFeatureDetails struct {
	lock   sync.Mutex
	loaded bool
	byName map[string]windows.WindowsOptionalFeature
}

// mqlWindowsOptionalFeatureInternal shares the lazily loaded details with the
// other features from the same windows.optionalFeatures enumeration. It is nil
// for a feature looked up by name, where the init function has already filled
// every field in from its single-feature query.
type mqlWindowsOptionalFeatureInternal struct {
	details *optionalFeatureDetails
}

func (w *mqlWindows) optionalFeatures() ([]any, error) {
	conn := w.MqlRuntime.Connection.(shared.Connection)

	if shared.WindowsNative(conn) {
		done := shared.NativeCall("optional-features")
		features, err := windows.NativeOptionalFeatures()
		done(err)
		if err == nil {
			return w.optionalFeatureResources(features)
		}
		shared.NativeFallback("optional-features", err)
		log.Debug().Err(err).Msg("native DISM feature list failed, falling back to PowerShell")
	}

	// query features
	encodedCmd := powershell.Encode(windows.QUERY_OPTIONAL_FEATURES)
	executedCmd, err := conn.RunCommand(encodedCmd)
	if err != nil {
		return nil, err
	}

	if executedCmd.ExitStatus != 0 {
		stderr, err := io.ReadAll(executedCmd.Stderr)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("failed to retrieve optional features: " + string(stderr))
	}

	features, err := windows.ParseWindowsOptionalFeatures(executedCmd.Stdout)
	if err != nil {
		return nil, err
	}
	return w.optionalFeatureResources(features)
}

// optionalFeatureResources turns an enumeration into windows.optionalFeature
// resources that share one lazily loaded set of details.
func (w *mqlWindows) optionalFeatureResources(features []windows.WindowsOptionalFeature) ([]any, error) {
	details := &optionalFeatureDetails{}
	mqlFeatures := make([]any, len(features))
	for i, feature := range features {

		mqlFeature, err := CreateResource(w.MqlRuntime, "windows.optionalFeature", map[string]*llx.RawData{
			"name":    llx.StringData(feature.Name),
			"enabled": llx.BoolData(feature.Enabled),
			"state":   llx.IntData(feature.State),
		})
		if err != nil {
			return nil, err
		}

		mqlFeature.(*mqlWindowsOptionalFeature).details = details
		mqlFeatures[i] = mqlFeature
	}

	return mqlFeatures, nil
}

func (f *mqlWindowsOptionalFeature) displayName() (string, error) {
	feature, err := f.fetchDetails()
	if err != nil {
		return "", err
	}
	return feature.DisplayName, nil
}

func (f *mqlWindowsOptionalFeature) description() (string, error) {
	feature, err := f.fetchDetails()
	if err != nil {
		return "", err
	}
	return feature.Description, nil
}

// fetchDetails loads the fields that DISM only reports for a named feature. For
// a feature that came from an enumeration this is one query for all of them,
// shared with its siblings; for a standalone feature it is a single-feature
// query.
func (f *mqlWindowsOptionalFeature) fetchDetails() (windows.WindowsOptionalFeature, error) {
	var empty windows.WindowsOptionalFeature

	name := f.GetName()
	if name.Error != nil {
		return empty, name.Error
	}

	conn := f.MqlRuntime.Connection.(shared.Connection)
	if shared.WindowsNative(conn) {
		// DismGetFeatureInfo answers one feature at a time, so the details of an
		// enumeration are read feature by feature, each only when asked for.
		done := shared.NativeCall("optional-feature-details")
		feature, found, err := windows.NativeOptionalFeature(name.Data)
		done(err)
		if err == nil {
			if !found {
				return empty, optionalFeatureNotFound(name.Data)
			}
			return feature, nil
		}
		shared.NativeFallback("optional-feature-details", err)
		log.Debug().Err(err).Str("feature", name.Data).Msg("native DISM details failed, falling back to PowerShell")
	}

	if f.details == nil {
		features, err := f.queryFeatures(windows.OptionalFeatureQuery(name.Data))
		if err != nil {
			return empty, err
		}
		for i := range features {
			// DISM treats `*`/`?` in -FeatureName as wildcards, so require an
			// exact match
			if features[i].Name == name.Data {
				return features[i], nil
			}
		}
		return empty, optionalFeatureNotFound(name.Data)
	}

	f.details.lock.Lock()
	defer f.details.lock.Unlock()

	if !f.details.loaded {
		features, err := f.queryFeatures(windows.QUERY_OPTIONAL_FEATURE_DETAILS)
		if err != nil {
			return empty, err
		}
		f.details.byName = make(map[string]windows.WindowsOptionalFeature, len(features))
		for i := range features {
			f.details.byName[features[i].Name] = features[i]
		}
		f.details.loaded = true
	}

	feature, ok := f.details.byName[name.Data]
	if !ok {
		return empty, optionalFeatureNotFound(name.Data)
	}
	return feature, nil
}

func (f *mqlWindowsOptionalFeature) queryFeatures(query string) ([]windows.WindowsOptionalFeature, error) {
	conn := f.MqlRuntime.Connection.(shared.Connection)

	executedCmd, err := conn.RunCommand(powershell.Encode(query))
	if err != nil {
		return nil, err
	}
	if executedCmd.ExitStatus != 0 {
		stderr, err := io.ReadAll(executedCmd.Stderr)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("failed to retrieve optional feature details: " + string(stderr))
	}

	return windows.ParseWindowsOptionalFeatures(executedCmd.Stdout)
}

// optionalFeatureNotFound is the error for a feature name DISM does not know on
// this image. It is not a disabled feature: the same capability can exist
// under another name (PowerShell-V2 on Windows 11 is
// MicrosoftWindowsPowerShellV2), so the lookup cannot answer for it.
func optionalFeatureNotFound(name string) error {
	return llx.NotFound(fmt.Errorf("windows.optionalFeature %q not found: DISM lists no feature with that name", name))
}
