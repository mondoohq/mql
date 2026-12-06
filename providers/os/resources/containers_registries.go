// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/types"
)

const (
	containersRegistriesConf       = "/etc/containers/registries.conf"
	containersRegistriesConfVendor = "/usr/share/containers/registries.conf"
	// containersShortNameAliasesCache holds the aliases the tools record
	// after a short name pull, for root. Its aliases take precedence over the
	// configuration's. Other users have their own, see
	// shortNameAliasesCachePath.
	containersShortNameAliasesCache = "/var/cache/containers/short-name-aliases.conf"
	// containersUserShortNamesFile is the aliases cache below a user's cache
	// directory.
	containersUserShortNamesFile   = "containers/short-name-aliases.conf"
	containersDefaultShortNameMode = "permissive"
)

// containersRegistriesDropInDirs are the drop-in directories root reads,
// highest priority first.
var containersRegistriesDropInDirs = []string{
	"/etc/containers/registries.rootful.conf.d",
	"/etc/containers/registries.conf.d",
	"/usr/share/containers/registries.rootful.conf.d",
	"/usr/share/containers/registries.conf.d",
}

// isRegistriesConfDFileName reports whether a drop-in is read. Unlike other
// *.d directories, hidden files are read too.
func isRegistriesConfDFileName(name string) bool {
	return strings.HasSuffix(name, ".conf")
}

// registriesConf is one containers-registries.conf(5) file. The global
// settings are pointers so that a file that leaves them out does not reset
// what an earlier file set.
type registriesConf struct {
	UnqualifiedSearchRegistries *[]string         `toml:"unqualified-search-registries"`
	ShortNameMode               string            `toml:"short-name-mode"`
	Registries                  []registryConf    `toml:"registry"`
	Aliases                     map[string]string `toml:"aliases"`
	// V1 is the version 1 format: [registries.search], [registries.insecure]
	// and [registries.block], each a list of registries.
	V1 struct {
		Search   registriesV1List `toml:"search"`
		Insecure registriesV1List `toml:"insecure"`
		Block    registriesV1List `toml:"block"`
	} `toml:"registries"`
	// isV1 is set when the file is in the version 1 format.
	isV1 bool
}

type registriesV1List struct {
	Registries []string `toml:"registries"`
}

type registryConf struct {
	Prefix             string         `toml:"prefix"`
	Location           string         `toml:"location"`
	Insecure           bool           `toml:"insecure"`
	Blocked            bool           `toml:"blocked"`
	MirrorByDigestOnly bool           `toml:"mirror-by-digest-only"`
	Mirrors            []registryConf `toml:"mirror"`
	PullFromMirror     string         `toml:"pull-from-mirror"`
}

// parseRegistriesConf decodes one file, brings it into the version 2 shape
// and checks it, as the tools do before merging it.
func parseRegistriesConf(content string) (registriesConf, error) {
	var c registriesConf
	if _, err := toml.Decode(content, &c); err != nil {
		return registriesConf{}, err
	}

	v1 := c.V1
	if len(v1.Search.Registries)+len(v1.Insecure.Registries)+len(v1.Block.Registries) > 0 {
		if c.UnqualifiedSearchRegistries != nil || len(c.Registries) > 0 || c.ShortNameMode != "" || c.Aliases != nil {
			return registriesConf{}, errors.New("mixing registries.conf version 1 and 2 settings is not supported")
		}
		c.isV1 = true
		byLocation := map[string]*registryConf{}
		entry := func(location string) *registryConf {
			location = strings.TrimRight(location, "/")
			if r, ok := byLocation[location]; ok {
				return r
			}
			r := &registryConf{Location: location}
			byLocation[location] = r
			return r
		}
		for _, l := range v1.Insecure.Registries {
			entry(l).Insecure = true
		}
		for _, l := range v1.Block.Registries {
			entry(l).Blocked = true
		}
		for _, r := range byLocation {
			c.Registries = append(c.Registries, *r)
		}
		if len(v1.Search.Registries) > 0 {
			search := append([]string{}, v1.Search.Registries...)
			c.UnqualifiedSearchRegistries = &search
		}
	}

	if err := validateRegistriesConf(&c); err != nil {
		return registriesConf{}, err
	}
	return c, nil
}

// The checks below are those containers/image applies to each file before it
// merges it (loadConfigFile, postProcessRegistries and newShortNameAliasCache
// in pkg/sysregistriesv2). A file that fails one makes Podman, Buildah,
// Skopeo and CRI-O refuse the whole configuration:
// https://github.com/containers/container-libs/blob/3679c607fdb12065658fc5258040528299edc5e3/image/pkg/sysregistriesv2/system_registries_v2.go#L391-L515
// https://github.com/containers/container-libs/blob/3679c607fdb12065658fc5258040528299edc5e3/image/pkg/sysregistriesv2/system_registries_v2.go#L869-L932
// https://github.com/containers/container-libs/blob/3679c607fdb12065658fc5258040528299edc5e3/image/pkg/sysregistriesv2/shortnames.go#L238-L327

// The image reference grammar of containers/image's docker/reference package,
// which differs from distribution/reference (no IPv6 domains, "-" separators):
// https://github.com/containers/container-libs/blob/3679c607fdb12065658fc5258040528299edc5e3/image/docker/reference/regexp.go
const (
	imageRefDomainComponent = `(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])`
	imageRefDomain          = imageRefDomainComponent + `(?:\.` + imageRefDomainComponent + `)*(?::[0-9]+)?`
	imageRefNameComponent   = `[a-z0-9]+(?:(?:[._]|__|[-]*)[a-z0-9]+)*`
	imageRefPath            = imageRefNameComponent + `(?:/` + imageRefNameComponent + `)*`
	imageRefTag             = `[\w][\w.-]{0,127}`
	imageRefDigest          = `[A-Za-z][A-Za-z0-9]*(?:[-_+.][A-Za-z][A-Za-z0-9]*)*[:][[:xdigit:]]{32,}`
	imageRefNameMaxLength   = 255
)

var (
	imageRefDomainRegexp    = regexp.MustCompile(`^` + imageRefDomain + `$`)
	imageRefRegexp          = regexp.MustCompile(`^((?:` + imageRefDomain + `/)?` + imageRefPath + `)(?::(` + imageRefTag + `))?(?:@(` + imageRefDigest + `))?$`)
	imageRefNameSplitRegexp = regexp.MustCompile(`^(?:(` + imageRefDomain + `)/)?(` + imageRefPath + `)$`)
)

// parseRegistryLocation trims trailing slashes and refuses URI schemes.
func parseRegistryLocation(input string) (string, error) {
	trimmed := strings.TrimRight(input, "/")
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		return "", fmt.Errorf("invalid location '%s': URI schemes are not supported", input)
	}
	return trimmed, nil
}

// validateRegistriesConf checks one file as containers/image does and brings
// it into the shape the tools merge: locations and prefixes trimmed, the
// prefix defaulting to the location, and the first entry kept for a prefix
// listed twice.
func validateRegistriesConf(c *registriesConf) error {
	type registryKey struct{ insecure, blocked bool }
	byLocation := map[string][]registryKey{}
	keyOf := func(r *registryConf) string {
		if r.Location == "" {
			return r.Prefix
		}
		return r.Location
	}

	for i := range c.Registries {
		r := &c.Registries[i]
		var err error
		if r.Location, err = parseRegistryLocation(r.Location); err != nil {
			return err
		}
		if r.Prefix == "" {
			if r.Location == "" {
				return errors.New("invalid condition: both location and prefix are unset")
			}
			r.Prefix = r.Location
		} else {
			if r.Prefix, err = parseRegistryLocation(r.Prefix); err != nil {
				return err
			}
			if !strings.HasPrefix(r.Prefix, "*.") && r.Location == "" {
				return errors.New("invalid condition: location is unset and prefix is not in the format: *.example.com")
			}
		}
		if r.PullFromMirror != "" {
			return fmt.Errorf("pull-from-mirror must not be set for a non-mirror registry %q", r.Prefix)
		}
		for j := range r.Mirrors {
			m := &r.Mirrors[j]
			if m.Location, err = parseRegistryLocation(m.Location); err != nil {
				return err
			}
			if m.Location == "" {
				return errors.New("invalid condition: mirror location is unset")
			}
			if r.MirrorByDigestOnly && m.PullFromMirror != "" {
				return fmt.Errorf("cannot set mirror usage mirror-by-digest-only for the registry (%q) and pull-from-mirror for per-mirror (%q) at the same time", r.Prefix, m.Location)
			}
			switch m.PullFromMirror {
			case "", "all", "digest-only", "tag-only":
			default:
				return fmt.Errorf("unsupported pull-from-mirror value %q for mirror %q", m.PullFromMirror, m.Location)
			}
		}
		k := keyOf(r)
		byLocation[k] = append(byLocation[k], registryKey{insecure: r.Insecure, blocked: r.Blocked})
	}

	// A registry may be listed several times, for several prefixes, but
	// always with the same insecure and blocked settings.
	for i := range c.Registries {
		r := &c.Registries[i]
		for _, other := range byLocation[keyOf(r)] {
			if r.Insecure != other.insecure {
				return fmt.Errorf("registry '%s' is defined multiple times with conflicting 'insecure' setting", r.Location)
			}
			if r.Blocked != other.blocked {
				return fmt.Errorf("registry '%s' is defined multiple times with conflicting 'blocked' setting", r.Location)
			}
		}
	}

	if c.UnqualifiedSearchRegistries != nil {
		for i, entry := range *c.UnqualifiedSearchRegistries {
			registry, err := parseRegistryLocation(entry)
			if err != nil {
				return err
			}
			if !imageRefDomainRegexp.MatchString(registry) {
				return fmt.Errorf("Invalid unqualified-search-registries entry %q", registry) //nolint:staticcheck // the text the containers tools print
			}
			(*c.UnqualifiedSearchRegistries)[i] = registry
		}
	}

	// The first entry for a prefix wins; later ones in the same file are
	// ignored.
	seen := map[string]bool{}
	unique := c.Registries[:0]
	for _, r := range c.Registries {
		if seen[r.Prefix] {
			continue
		}
		seen[r.Prefix] = true
		unique = append(unique, r)
	}
	c.Registries = unique

	switch c.ShortNameMode {
	case "", "disabled", "enforcing", "permissive":
	default:
		return fmt.Errorf("invalid short-name mode: %q", c.ShortNameMode)
	}

	for _, r := range c.Registries {
		if strings.HasPrefix(r.Prefix, "*.") && strings.ContainsAny(r.Prefix, "/@:") {
			return fmt.Errorf("Wildcarded prefix should be in the format: *.example.com. Current prefix %q is incorrectly formatted", r.Prefix) //nolint:staticcheck // the text the containers tools print
		}
	}

	return validateRegistryAliases(c.Aliases)
}

// validateRegistryAliases checks every alias and reports all that fail, as
// the tools do. An alias set to "" removes an earlier one and is not checked.
func validateRegistryAliases(aliases map[string]string) error {
	names := make([]string, 0, len(aliases))
	for name := range aliases {
		names = append(names, name)
	}
	sort.Strings(names)

	errs := []error{}
	for _, name := range names {
		if err := validateShortName(name); err != nil {
			errs = append(errs, err)
		}
		if value := aliases[name]; value != "" {
			if err := validateShortNameValue(value); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("validating short-name aliases: %w", errors.Join(errs...))
	}
	return nil
}

// parsedImageRef is an image reference split into its parts.
type parsedImageRef struct {
	domain, tag, digest string
}

func parseImageRef(s string) (parsedImageRef, error) {
	m := imageRefRegexp.FindStringSubmatch(s)
	if m == nil {
		switch {
		case s == "":
			return parsedImageRef{}, errors.New("repository name must have at least one component")
		case imageRefRegexp.MatchString(strings.ToLower(s)):
			return parsedImageRef{}, errors.New("repository name must be lowercase")
		default:
			return parsedImageRef{}, errors.New("invalid reference format")
		}
	}
	if len(m[1]) > imageRefNameMaxLength {
		return parsedImageRef{}, fmt.Errorf("repository name must not be more than %v characters", imageRefNameMaxLength)
	}
	ref := parsedImageRef{tag: m[2], digest: m[3]}
	if n := imageRefNameSplitRegexp.FindStringSubmatch(m[1]); n != nil {
		ref.domain = n[1]
	}
	return ref, nil
}

func isRegistryDomain(domain string) bool {
	return strings.ContainsAny(domain, ".:") || domain == "localhost"
}

// validateShortName checks the name of an alias: a short name, without a
// registry, tag or digest.
func validateShortName(name string) error {
	ref, err := parseImageRef(name)
	if err != nil {
		return fmt.Errorf("cannot parse short name: %q: %w", name, err)
	}
	switch {
	case ref.digest != "":
		return fmt.Errorf("invalid short name %q: must not contain digest", name)
	case ref.tag != "":
		return fmt.Errorf("invalid short name %q: must not contain tag", name)
	case isRegistryDomain(ref.domain):
		return fmt.Errorf("invalid short name %q: must not contain registry", name)
	}
	return nil
}

// validateShortNameValue checks the image an alias stands for: a registry
// and repository, without a tag or digest.
func validateShortNameValue(value string) error {
	ref, err := parseImageRef(value)
	if err != nil {
		return fmt.Errorf("parsing alias %q: %w", value, err)
	}
	switch {
	case ref.digest != "":
		return fmt.Errorf("invalid alias %q: must not contain digest", value)
	case ref.tag != "":
		return fmt.Errorf("invalid alias %q: must not contain tag", value)
	case !isRegistryDomain(ref.domain):
		return fmt.Errorf("invalid alias %q: must contain registry and repository", value)
	}
	return nil
}

// mergeRegistriesConf applies a later file to the configuration so far: the
// settings it sets replace earlier ones, a registry entry replaces the one
// with the same prefix, and an alias set to "" is removed.
func mergeRegistriesConf(dst *registriesConf, src registriesConf) {
	byPrefix := map[string]registryConf{}
	for _, r := range dst.Registries {
		byPrefix[r.Prefix] = r
	}
	for _, r := range src.Registries {
		byPrefix[r.Prefix] = r
	}
	prefixes := make([]string, 0, len(byPrefix))
	for p := range byPrefix {
		prefixes = append(prefixes, p)
	}
	sort.Strings(prefixes)
	dst.Registries = make([]registryConf, 0, len(prefixes))
	for _, p := range prefixes {
		dst.Registries = append(dst.Registries, byPrefix[p])
	}

	if src.UnqualifiedSearchRegistries != nil {
		dst.UnqualifiedSearchRegistries = src.UnqualifiedSearchRegistries
	}
	if src.ShortNameMode != "" {
		dst.ShortNameMode = src.ShortNameMode
	}
	mergeRegistryAliases(dst, src.Aliases)
}

func mergeRegistryAliases(dst *registriesConf, aliases map[string]string) {
	for name, value := range aliases {
		if dst.Aliases == nil {
			dst.Aliases = map[string]string{}
		}
		if value == "" {
			delete(dst.Aliases, name)
			continue
		}
		dst.Aliases[name] = value
	}
}

type mqlContainersRegistriesInternal struct {
	lock   sync.Mutex
	loaded bool
	paths  []string
	conf   registriesConf
	err    error
	// aliasesErr is set when the aliases cache exists but the scan may not
	// read it. The aliases are then unknown; every other setting is not.
	aliasesErr error
}

// load reads and merges the configuration once for all fields.
func (r *mqlContainersRegistries) load() ([]string, registriesConf, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.loaded {
		return r.paths, r.conf, r.err
	}
	r.loaded = true

	paths, conf, err := r.read()
	if err != nil {
		r.err = err
		return nil, registriesConf{}, err
	}
	r.paths, r.conf = paths, conf
	return paths, conf, nil
}

// read finds and merges the configuration files. A file that exists but
// cannot be checked or read is an error, never an empty configuration, so
// that settings the tools apply are not silently left out. The one
// exception is a refusal to read the aliases cache, which only leaves the
// aliases unknown (see aliasesErr).
func (r *mqlContainersRegistries) read() ([]string, registriesConf, error) {
	main := containersRegistriesConf
	ok, err := registriesFileExists(r.MqlRuntime, main)
	if err != nil {
		return nil, registriesConf{}, err
	}
	if !ok {
		main = containersRegistriesConfVendor
		if ok, err = registriesFileExists(r.MqlRuntime, main); err != nil {
			return nil, registriesConf{}, err
		}
	}
	paths := []string{}
	if ok {
		paths = append(paths, main)
	}
	dropIns, err := listConfDFilesWith(r.MqlRuntime, containersRegistriesDropInDirs, isRegistriesConfDFileName)
	if err != nil {
		return nil, registriesConf{}, err
	}
	paths = append(paths, dropIns...)

	conf := registriesConf{}
	for i, p := range paths {
		isDropIn := i >= len(paths)-len(dropIns)
		c, err := readRegistriesConf(r.MqlRuntime, p, isDropIn)
		if err != nil {
			return nil, registriesConf{}, err
		}
		mergeRegistriesConf(&conf, c)
	}

	cachePath := r.shortNameAliasesCache()
	if cachePath == "" {
		return paths, conf, nil
	}
	aliases, ok, err := readShortNameAliasesCache(r.MqlRuntime, cachePath)
	switch {
	case err != nil && errors.Is(err, fs.ErrPermission):
		r.aliasesErr = err
	case err != nil:
		return nil, registriesConf{}, err
	case ok:
		mergeRegistryAliases(&conf, aliases)
		paths = append(paths, cachePath)
	}
	return paths, conf, nil
}

// shortNameAliasesCacheCommand prints what containers/image picks the
// aliases cache by: the effective user ID, the user ID Podman records when it
// runs rootless in a user namespace, XDG_CACHE_HOME and HOME.
const shortNameAliasesCacheCommand = `/bin/sh -c 'id -u; printf "%s\n" "${_CONTAINERS_ROOTLESS_UID-}" "${XDG_CACHE_HOME-}" "${HOME-}"'`

// shortNameAliasesCache is the aliases cache the tools use for the user the
// scan runs as. A connection that cannot run commands reads a filesystem,
// an image or a snapshot, which has no user, so it gets root's.
func (r *mqlContainersRegistries) shortNameAliasesCache() string {
	conn, ok := r.MqlRuntime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return containersShortNameAliasesCache
	}
	o, err := CreateResource(r.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData(shortNameAliasesCacheCommand),
	})
	if err != nil {
		log.Debug().Err(err).Msg("containers.registries> cannot determine the scan user")
		return containersShortNameAliasesCache
	}
	cmd := o.(*mqlCommand)
	if exit := cmd.GetExitcode(); exit.Error != nil || exit.Data != 0 {
		log.Debug().Msg("containers.registries> cannot determine the scan user, using root's aliases cache")
		return containersShortNameAliasesCache
	}
	return shortNameAliasesCachePath(cmd.GetStdout().Data)
}

// shortNameAliasesCachePath picks the aliases cache from the output of
// shortNameAliasesCacheCommand, as containers/image does: root's in /var/cache,
// any other user's in $XDG_CACHE_HOME, or $HOME/.cache without it. The user is
// the one Podman recorded in _CONTAINERS_ROOTLESS_UID if set, the effective
// user otherwise. A user without either directory has no cache, as the tools
// then fail to resolve one, and the result is "".
// https://github.com/containers/container-libs/blob/3679c607fdb12065658fc5258040528299edc5e3/image/pkg/sysregistriesv2/shortnames.go#L31-L49
// https://github.com/containers/container-libs/blob/3679c607fdb12065658fc5258040528299edc5e3/image/internal/rootless/rootless.go#L17-L24
// https://github.com/containers/container-libs/blob/3679c607fdb12065658fc5258040528299edc5e3/storage/pkg/homedir/homedir.go#L28-L37
func shortNameAliasesCachePath(out string) string {
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	for len(lines) < 4 {
		lines = append(lines, "")
	}
	euid, rootlessUID, xdgCacheHome, home := strings.TrimSpace(lines[0]), lines[1], lines[2], lines[3]
	uid := euid
	if rootlessUID != "" {
		uid = rootlessUID
	}
	if n, err := strconv.Atoi(uid); err != nil || n == 0 {
		// Atoi of an unset or unparsable value gives 0 in containers/image too
		return containersShortNameAliasesCache
	}
	switch {
	case xdgCacheHome != "":
		return path.Join(xdgCacheHome, containersUserShortNamesFile)
	case home != "":
		return path.Join(home, ".cache", containersUserShortNamesFile)
	default:
		return ""
	}
}

func registriesFile(runtime *plugin.Runtime, p string) (*mqlFile, error) {
	f, err := CreateResource(runtime, "file", map[string]*llx.RawData{"path": llx.StringData(p)})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

func registriesFileExists(runtime *plugin.Runtime, p string) (bool, error) {
	f, err := registriesFile(runtime, p)
	if err != nil {
		return false, err
	}
	exists := f.GetExists()
	return exists.Data, exists.Error
}

// readRegistriesConf reads one configuration file. A file the tools refuse
// to load, because it does not parse or fails their checks, is an error
// naming the file and the rule.
func readRegistriesConf(runtime *plugin.Runtime, p string, isDropIn bool) (registriesConf, error) {
	f, err := registriesFile(runtime, p)
	if err != nil {
		return registriesConf{}, err
	}
	content := f.GetContent()
	if content.Error != nil {
		return registriesConf{}, content.Error
	}
	c, err := parseRegistriesDropIn(content.Data, isDropIn)
	if err != nil {
		return registriesConf{}, llx.MalformedData(fmt.Errorf("loading registries configuration %q: %w", p, err))
	}
	return c, nil
}

// parseRegistriesDropIn parses one file. Drop-ins must be in the version 2
// format: containers/image releases that still read version 1 read it only
// in registries.conf itself.
// https://github.com/containers/image/blob/v5.29.2/pkg/sysregistriesv2/system_registries_v2.go#L737-L742
func parseRegistriesDropIn(content string, isDropIn bool) (registriesConf, error) {
	c, err := parseRegistriesConf(content)
	if err != nil {
		return registriesConf{}, err
	}
	if isDropIn && c.isV1 {
		return registriesConf{}, errors.New("registry must be in v2 format but is in v1")
	}
	return c, nil
}

// readShortNameAliasesCache reads the aliases the tools recorded. Only the
// aliases table of this file is read, and its aliases are checked like those
// of the configuration. A cache that does not exist has no aliases, and ok is
// false.
func readShortNameAliasesCache(runtime *plugin.Runtime, p string) (map[string]string, bool, error) {
	f, err := registriesFile(runtime, p)
	if err != nil {
		return nil, false, err
	}
	exists := f.GetExists()
	if exists.Error != nil {
		return nil, false, exists.Error
	}
	if !exists.Data {
		return nil, false, nil
	}
	content := f.GetContent()
	if content.Error != nil {
		return nil, false, content.Error
	}
	aliases, err := parseShortNameAliasesCache(content.Data)
	if err != nil {
		return nil, false, llx.MalformedData(fmt.Errorf("loading short-name aliases config file %q: %w", p, err))
	}
	return aliases, true, nil
}

func parseShortNameAliasesCache(content string) (map[string]string, error) {
	var c struct {
		Aliases map[string]string `toml:"aliases"`
	}
	if _, err := toml.Decode(content, &c); err != nil {
		return nil, err
	}
	if err := validateRegistryAliases(c.Aliases); err != nil {
		return nil, err
	}
	return c.Aliases, nil
}

func (r *mqlContainersRegistries) files() ([]any, error) {
	paths, _, err := r.load()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, p := range paths {
		f, err := CreateResource(r.MqlRuntime, "file", map[string]*llx.RawData{"path": llx.StringData(p)})
		if err != nil {
			return nil, err
		}
		res = append(res, f)
	}
	return res, nil
}

func (r *mqlContainersRegistries) unqualifiedSearchRegistries() ([]any, error) {
	_, conf, err := r.load()
	if err != nil {
		return nil, err
	}
	if conf.UnqualifiedSearchRegistries == nil {
		return []any{}, nil
	}
	return stringsToAny(*conf.UnqualifiedSearchRegistries), nil
}

func (r *mqlContainersRegistries) shortNameMode() (string, error) {
	paths, conf, err := r.load()
	if err != nil {
		return "", err
	}
	if conf.ShortNameMode == "" {
		// the tools' default describes nothing when none is installed
		if len(paths) == 0 && containersEnginesAbsent(r.MqlRuntime) {
			r.ShortNameMode.State = plugin.StateIsSet | plugin.StateIsNull
			return "", nil
		}
		return containersDefaultShortNameMode, nil
	}
	return conf.ShortNameMode, nil
}

func (r *mqlContainersRegistries) aliases() (map[string]any, error) {
	_, conf, err := r.load()
	if err != nil {
		return nil, err
	}
	if r.aliasesErr != nil {
		if !plugin.StructuredErrors() {
			r.Aliases.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, llx.Forbidden(fmt.Errorf("cannot read the short-name aliases cache: %w", r.aliasesErr))
	}
	res := map[string]any{}
	for k, v := range conf.Aliases {
		res[k] = v
	}
	return res, nil
}

func (r *mqlContainersRegistries) list() ([]any, error) {
	_, conf, err := r.load()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, reg := range conf.Registries {
		mirrors := []any{}
		for i, m := range reg.Mirrors {
			pull := m.PullFromMirror
			if pull == "" {
				pull = "all"
			}
			mirror, err := CreateResource(r.MqlRuntime, "containers.registry.mirror", map[string]*llx.RawData{
				"__id":           llx.StringData("containers.registry.mirror/" + reg.Prefix + "/" + strconv.Itoa(i)),
				"location":       llx.StringData(m.Location),
				"insecure":       llx.BoolData(m.Insecure),
				"pullFromMirror": llx.StringData(pull),
			})
			if err != nil {
				return nil, err
			}
			mirrors = append(mirrors, mirror)
		}
		registry, err := CreateResource(r.MqlRuntime, "containers.registry", map[string]*llx.RawData{
			"__id":               llx.StringData("containers.registry/" + reg.Prefix),
			"prefix":             llx.StringData(reg.Prefix),
			"location":           llx.StringData(reg.Location),
			"insecure":           llx.BoolData(reg.Insecure),
			"blocked":            llx.BoolData(reg.Blocked),
			"mirrorByDigestOnly": llx.BoolData(reg.MirrorByDigestOnly),
			"mirrors":            llx.ArrayData(mirrors, types.Resource("containers.registry.mirror")),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, registry)
	}
	return res, nil
}
