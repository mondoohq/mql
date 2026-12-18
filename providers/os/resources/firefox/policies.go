// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package firefox resolves the enterprise policy configuration a managed
// Firefox installation runs under, and normalizes it into one shape that is
// the same on every platform.
//
// Firefox reads its policy set from a JSON file on all platforms and, on
// Windows, additionally from the registry. The two arrive in very different
// shapes — a nested JSON document on one side, a key/value tree with registry
// types on the other — and this package projects the registry side onto the
// JSON side so a single check works everywhere.
//
// The resolution rules below are not invented; they follow what Firefox itself
// does in toolkit/components/enterprisepolicies. Deviations are called out at
// the point they are made.
package firefox

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Kind names the sort of input an enterprise policy configuration was read
// from.
const (
	KindFile        = "file"
	KindRegistry    = "registry"
	KindPreferences = "preferences"
)

// Source is one input to the effective configuration, before merging.
type Source struct {
	// Kind is KindFile, KindRegistry or KindPreferences.
	Kind string
	// Path is the filesystem path or the registry key this configuration was
	// read from.
	Path string
	// Params is the normalized policy set this source declares on its own.
	Params map[string]any
}

// PolicyFileName is the name Firefox gives its policy document wherever it
// looks for one.
const PolicyFileName = "policies.json"

// SystemPolicyFile is the administrator-owned policy file on Linux.
//
// Firefox builds this path as SysConfD/policies/policies.json, where SysConfD
// is /etc/<lowercased application name> (xpcom/io/SpecialSystemDirectory.cpp,
// GetUnixSystemConfigDir). The name comes from the application, not from the
// package: Debian's firefox-esr package sets Name=Firefox and only
// RemotingName=firefox-esr in application.ini, so an ESR install reads
// /etc/firefox as well — verified against a Debian firefox-esr 140.13.0
// installation. There is deliberately no /etc/firefox-esr candidate; that
// directory is not a path Firefox consults.
const SystemPolicyFile = "/etc/firefox/policies/policies.json"

// linuxInstallPrefixes are the installation directories a distribution puts
// Firefox in.
//
// Firefox itself does not use a list. It reads
// dirname(realpath("/proc/self/exe")) + "/distribution/policies.json"
// (XREAppDist, nsXREDirProvider.cpp), so the location follows whichever binary
// is running. Off-host we have no running process to ask, so we probe the
// known layouts instead.
//
// The -esr entries carry the weight here. Debian and Ubuntu ship Firefox as
// the firefox-esr package, installed to /usr/lib/firefox-esr; a list covering
// only /usr/lib/firefox and /usr/lib64/firefox reads the two most widely
// deployed Linux Firefoxes as unconfigured, which is indistinguishable from a
// host where policy was never applied.
var linuxInstallPrefixes = []string{
	"/usr/lib/firefox",
	"/usr/lib64/firefox",
	"/usr/lib/firefox-esr",
	"/usr/lib64/firefox-esr",
	// Debian resolves /usr/lib/firefox-esr/distribution through a symlink to
	// here. Listing the target as well keeps the lookup working on a
	// connection that cannot follow a symlink out of the directory it reads.
	"/usr/share/firefox",
	"/usr/share/firefox-esr",
	"/opt/firefox",
	"/usr/local/lib/firefox",
	"/snap/firefox/current/usr/lib/firefox",
}

// darwinInstallPrefixes are the application bundles whose Resources directory
// Firefox resolves XREAppDist to on macOS.
var darwinInstallPrefixes = []string{
	"/Applications/Firefox.app/Contents/Resources",
}

// windowsInstallPrefixes are the default installation directories on Windows.
var windowsInstallPrefixes = []string{
	`C:\Program Files\Mozilla Firefox`,
	`C:\Program Files (x86)\Mozilla Firefox`,
}

// PolicyFileCandidates returns the policy files to probe on a platform, in the
// order Firefox would consult them. The first one that exists is the one that
// applies: Firefox reads exactly one policy file and never merges two
// (JSONPoliciesProvider._getConfigurationFile returns a single nsIFile, and
// _readData reads only that one), so a candidate later in the list is a
// fallback, not an addition.
//
// platform is "windows", "darwin", or anything else for Linux and the other
// unix-likes.
func PolicyFileCandidates(platform string) []string {
	switch platform {
	case "windows":
		return distributionFiles(windowsInstallPrefixes, `\`)
	case "darwin":
		// macOS has no /etc lookup — the SysConfD branch in
		// _getConfigurationFile is gated on the platform being linux.
		return distributionFiles(darwinInstallPrefixes, "/")
	default:
		// The administrator-owned file wins outright over the install prefix.
		return append([]string{SystemPolicyFile}, distributionFiles(linuxInstallPrefixes, "/")...)
	}
}

// Flathub's Firefox runs in a sandbox that has no view of the host's /etc or
// of any distribution install prefix. Its SysConfD is /app/etc/firefox, which
// flatpak fills from the org.mozilla.firefox.systemconfig extension, so an
// administrator deploys its policy file into that extension's directory on the
// host instead.
const (
	// FlatpakAppID is the Flathub application ID of Firefox.
	FlatpakAppID = "org.mozilla.firefox"
	// FlatpakSystemConfigID is the extension Flathub's Firefox mounts as
	// /app/etc/firefox.
	FlatpakSystemConfigID = "org.mozilla.firefox.systemconfig"
	// flatpakSystemConfigBranch is the branch the extension point asks for.
	flatpakSystemConfigBranch = "stable"

	// FlatpakSystemInstallation is the system-wide flatpak installation.
	FlatpakSystemInstallation = "/var/lib/flatpak"
	// FlatpakUserInstallation is a user's flatpak installation, relative to
	// the home directory.
	FlatpakUserInstallation = ".local/share/flatpak"
)

// flatpakArches are the architectures Flathub builds Firefox for. Flatpak
// only mounts the extension for the host's own architecture.
var flatpakArches = []string{"x86_64", "aarch64"}

// FlatpakApp is the directory a flatpak installation keeps the Firefox app in.
func FlatpakApp(installation string) string {
	return installation + "/app/" + FlatpakAppID
}

// FlatpakSystemConfigDirs are the directories, one per architecture, a
// flatpak installation mounts as Firefox's /app/etc/firefox. arch narrows the
// list to the host's architecture; an empty arch keeps every one.
func FlatpakSystemConfigDirs(installation, arch string) []string {
	// Container images report Go's architecture names rather than uname's.
	switch arch {
	case "amd64":
		arch = "x86_64"
	case "arm64":
		arch = "aarch64"
	}
	var res []string
	for _, a := range flatpakArches {
		if arch != "" && a != arch {
			continue
		}
		res = append(res, installation+"/extension/"+FlatpakSystemConfigID+"/"+a+"/"+flatpakSystemConfigBranch)
	}
	return res
}

// flatpakPolicyFile is where the policy file sits inside a systemconfig
// extension directory, mirroring /etc/firefox/policies/policies.json.
func flatpakPolicyFile(extensionDir string) string {
	return extensionDir + "/policies/" + PolicyFileName
}

// LinuxHost answers the questions LinuxPolicyFileCandidates needs about a
// host: whether a path exists, which home directories it has, and its
// architecture.
type LinuxHost struct {
	Exists func(path string) bool
	Homes  func() []string
	Arch   string
}

// LinuxPolicyFileCandidates returns the policy files to probe on a Linux host,
// in the order the installed Firefox would consult them.
//
// A distribution Firefox (a Firefox binary in one of the install prefixes, or
// the snap, which is granted read access to /etc/firefox/policies) reads
// SystemPolicyFile and then its install prefix. Flathub's Firefox reads
// neither: it reads its systemconfig extension. Crediting /etc/firefox to a
// host whose only Firefox is the flatpak reports a policy the browser never
// loads, so the flatpak locations are used only when no distribution Firefox
// is installed. On a host that has both, the distribution Firefox is reported,
// as it was before flatpak was considered.
//
// Flatpak resolves an extension from the running user's installation before
// the system one, and a user's extension directory replaces the system one
// even when it holds no policy file (verified on Flathub Firefox 157 with
// flatpak 1.14 and 1.16). So when any user has their own systemconfig
// extension, that user's Firefox is not governed by the system file; the
// first such user's policy file is the only candidate, and a missing one
// reads as unconfigured rather than crediting the administrator's file.
func LinuxPolicyFileCandidates(host LinuxHost) []string {
	native := PolicyFileCandidates("linux")
	if linuxDistributionFirefox(host) {
		return native
	}

	flatpak := host.Exists(FlatpakApp(FlatpakSystemInstallation))
	var homes []string
	if host.Homes != nil {
		homes = host.Homes()
	}
	if !flatpak {
		for _, home := range homes {
			if host.Exists(FlatpakApp(userInstallation(home))) {
				flatpak = true
				break
			}
		}
	}
	if !flatpak {
		// No Firefox found at all. Keep probing the distribution locations,
		// which is what this resource has always done.
		return native
	}

	for _, home := range homes {
		for _, dir := range FlatpakSystemConfigDirs(userInstallation(home), host.Arch) {
			if host.Exists(dir) {
				return []string{flatpakPolicyFile(dir)}
			}
		}
	}

	var res []string
	for _, dir := range FlatpakSystemConfigDirs(FlatpakSystemInstallation, host.Arch) {
		res = append(res, flatpakPolicyFile(dir))
	}
	return res
}

// linuxFirefoxBinaries are the names a Firefox install prefix holds its binary
// under: Debian's firefox-esr package names it after itself.
var linuxFirefoxBinaries = []string{"firefox", "firefox-bin", "firefox-esr"}

// linuxDistributionFirefox reports whether a Firefox binary sits in one of
// the install prefixes. The prefix alone is not enough: removing the package
// leaves it behind while other packages own files in it (Leap 16.0's
// mozilla-openh264 and branding packages keep defaults/pref there, Rocky 10
// leaves empty defaults directories), and the Firefox left on such a host may
// be the flatpak, which does not read /etc/firefox.
func linuxDistributionFirefox(host LinuxHost) bool {
	for _, prefix := range linuxInstallPrefixes {
		if !host.Exists(prefix) {
			continue
		}
		for _, bin := range linuxFirefoxBinaries {
			if host.Exists(prefix + "/" + bin) {
				return true
			}
		}
	}
	return false
}

func userInstallation(home string) string {
	return strings.TrimSuffix(home, "/") + "/" + FlatpakUserInstallation
}

func distributionFiles(prefixes []string, sep string) []string {
	res := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		res = append(res, strings.Join([]string{prefix, "distribution", PolicyFileName}, sep))
	}
	return res
}

// policyDocument is the envelope Firefox expects: every policy lives under a
// single top-level "policies" object.
type policyDocument struct {
	Policies map[string]any `json:"policies"`
}

// ParsePolicyFile extracts the policy set from a policies.json document.
//
// It returns a nil map with a nil error when the document is well-formed but
// carries no policies — an empty file, or one whose "policies" object is
// absent or empty. Callers must treat that as "this source contributes
// nothing", which is a resolved answer and not a failure.
//
// A document that is not valid JSON is an error. Firefox itself logs and
// ignores a malformed file, but an audit wants to know the difference between
// "no policy is deployed here" and "a policy is deployed and the browser
// silently threw it away" — the second is a misconfiguration worth surfacing,
// and reporting it as the first would be a false all-clear.
func ParsePolicyFile(content []byte) (map[string]any, error) {
	if len(strings.TrimSpace(string(content))) == 0 {
		return nil, nil
	}

	var doc policyDocument
	if err := json.Unmarshal(content, &doc); err != nil {
		return nil, fmt.Errorf("failed to parse Firefox policy file: %w", err)
	}
	if len(doc.Policies) == 0 {
		return nil, nil
	}
	return doc.Policies, nil
}

// Merge combines sources into the effective policy set.
//
// sources must be ordered by increasing precedence, so the last entry wins a
// conflicting key. The merge is shallow, at the top-level policy key only,
// which is what Firefox's CombinedProvider does:
//
//	// Combine policies with primaryProvider taking precedence.
//	// We only do this for top level policies.
//	this._policies = primaryProvider._policies;
//	for (let policyName of Object.keys(secondaryProvider.policies)) {
//	  if (!(policyName in this._policies)) {
//	    this._policies[policyName] = secondaryProvider.policies[policyName];
//	  }
//	}
//
// The consequence is worth stating because it surprises people: if the winning
// source sets a policy at all, the losing source's object for that same policy
// is discarded whole rather than merged into it. A registry that sets
// SanitizeOnShutdown\Cookies replaces the file's entire SanitizeOnShutdown
// object, including the keys it does not mention.
//
// Merge returns nil when no source contributes anything, so an unmanaged host
// resolves to a null policy set rather than an empty one.
func Merge(sources []Source) map[string]any {
	var res map[string]any
	for _, source := range sources {
		for name, value := range source.Params {
			if res == nil {
				res = map[string]any{}
			}
			res[name] = value
		}
	}
	return res
}

// DarwinPreferenceFiles are the org.mozilla.firefox preference files on
// macOS that carry enterprise policy, in increasing order of precedence: the
// computer-wide preferences an administrator writes, then the managed
// preferences a configuration profile installs. Firefox's
// macOSPoliciesProvider reads its policies from NSUserDefaults for its
// bundle, which searches the managed preferences before the application's
// own, so a profile outranks /Library/Preferences per top-level key.
//
// The users' own ~/Library/Preferences/org.mozilla.firefox.plist is not
// read: it is not administered, and besides any policy a user sets it holds
// the window and panel state of the application, which Firefox filters out
// against its policy schema.
var DarwinPreferenceFiles = []string{
	"/Library/Preferences/org.mozilla.firefox.plist",
	"/Library/Managed Preferences/org.mozilla.firefox.plist",
}

// PoliciesEnabledKey is the preference that turns the macOS policy source
// on. Firefox ignores the preferences unless it reads as true
// (nsMacPreferencesReader::PoliciesEnabled).
const PoliciesEnabledKey = "EnterprisePoliciesEnabled"

// PreferencesEnabled reports whether the preference layers, in increasing
// order of precedence, turn the macOS policy source on. The layer with the
// highest precedence that sets the key decides, as NSUserDefaults does.
func PreferencesEnabled(layers []map[string]any) bool {
	for i := len(layers) - 1; i >= 0; i-- {
		if v, ok := layers[i][PoliciesEnabledKey]; ok {
			return preferenceBool(v)
		}
	}
	return false
}

// preferenceBool reads a preference the way NSUserDefaults' boolForKey does:
// a boolean, a non-zero number, or a string NSString's boolValue reads as
// true (it starts with Y, y, T, t or a digit 1-9 after optional whitespace,
// sign and leading zeros).
func preferenceBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case int64:
		return x != 0
	case string:
		t := strings.TrimLeft(strings.TrimSpace(x), "+-")
		t = strings.TrimLeft(t, "0")
		if t == "" {
			return false
		}
		return strings.ContainsRune("YyTt123456789", rune(t[0]))
	}
	return false
}

// ParsePreferences turns one org.mozilla.firefox preference layer into a
// policy set. PoliciesEnabledKey is the switch, not a policy, and is left
// out. Keys joined with "__" name nested settings ("Proxy__Mode" is
// Proxy.Mode), which Firefox's macOSPoliciesParser expands. It returns nil
// when the layer carries no policy.
func ParsePreferences(prefs map[string]any) map[string]any {
	// Sorted, so a policy given whole ("Proxy") is in place before the
	// nested keys that add to it ("Proxy__Mode").
	keys := make([]string, 0, len(prefs))
	for key := range prefs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var res map[string]any
	for _, key := range keys {
		value := prefs[key]
		if key == PoliciesEnabledKey {
			continue
		}
		if res == nil {
			res = map[string]any{}
		}
		parts := strings.Split(key, "__")
		cur := res
		for _, part := range parts[:len(parts)-1] {
			next, ok := cur[part].(map[string]any)
			if !ok {
				next = map[string]any{}
				cur[part] = next
			}
			cur = next
		}
		cur[parts[len(parts)-1]] = value
	}
	return res
}

// Describe names where an effective configuration came from, for the resource's
// `source` field: the kinds that contributed, joined with "+" in the order
// "file", "registry", "preferences" (for example "file+registry"), or ""
// when nothing contributed.
func Describe(sources []Source) string {
	var kinds []string
	for _, kind := range []string{KindFile, KindRegistry, KindPreferences} {
		for _, source := range sources {
			if source.Kind == kind {
				kinds = append(kinds, kind)
				break
			}
		}
	}
	return strings.Join(kinds, "+")
}
