// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"go.mondoo.com/mql/mrn"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const (
	// OptionHclSource names the root module a state or plan was applied
	// from, in the form ParseHclSource reads. A local directory is stored as
	// an absolute path.
	OptionHclSource = "hcl-source"
	// OptionRootModule names the root module inside the configuration
	// OptionHclSource names, relative to it.
	OptionRootModule = "root-module"
	// OptionWorkspace is the workspace a state or plan belongs to.
	OptionWorkspace = "workspace"
	// DefaultWorkspace is the workspace Terraform and OpenTofu use when none
	// was selected.
	DefaultWorkspace = "default"

	// HclConnectionType is the connection type of an HCL configuration read
	// from a local path.
	HclConnectionType = "terraform-hcl"

	// platformIDRuntime is the runtime segment of every Terraform platform id.
	// It stays "terraform" for OpenTofu as well: the id names the
	// configuration, not the tool that applies it.
	platformIDRuntime = "terraform"

	// subdirSeparator separates a configuration from the root module
	// directory inside it, as `//` does in a Terraform module source.
	subdirSeparator = "//"
)

// The resource that stands for the configuration on a state or plan asset is
// the state or plan resource itself. Its type and id are the anchor of the
// `hclSource` field and the source end of the relationship stored on the
// asset, so both are read from here.
const (
	StateResourceType = "terraform.state"
	StateResourceID   = "terraform.state"
	PlanResourceType  = "terraform.plan"
	PlanResourceID    = "terraform.plan"
)

// RootModuleResourceType is the resource of a root module in a configuration.
const RootModuleResourceType = "terraform.rootModule"

// RootModuleResourceID is the id of the root module resource for dir, the
// root module's directory relative to the scanned directory, "." for the
// scanned directory itself. The configuration scan and the relationship
// from a state or plan both build the id here, so the two agree.
func RootModuleResourceID(dir string) string {
	return RootModuleResourceType + "/" + dir
}

// HclSourceForm is the way the configuration of a state or plan was named.
type HclSourceForm int

const (
	// HclSourcePath is a local directory.
	HclSourcePath HclSourceForm = iota + 1
	// HclSourceGit is a git URL.
	HclSourceGit
	// HclSourceMrn is the MRN of the configuration's asset.
	HclSourceMrn
)

// HclSource is the root module a state or plan was applied from: the
// configuration asset that holds it, and its directory in that asset.
type HclSource struct {
	Form HclSourceForm
	// Value is what was given. A local directory is absolute.
	Value string
	// PlatformID is the platform id of the configuration asset, the one a
	// configuration scan of the same place gives. Empty for an MRN.
	PlatformID string
	// Mrn is set for the MRN form only.
	Mrn string
	// Dir is the absolute path of the configuration asset's directory, for
	// a local directory only.
	Dir string
	// RootModuleDir is the root module's directory relative to the
	// configuration asset's directory, with forward slashes, "." for that
	// directory itself.
	RootModuleDir string
}

// ErrInvalidHclSource is returned, wrapped, for a value that is none of the
// accepted forms.
var ErrInvalidHclSource = errors.New("invalid --hcl-source")

// ParseHclSource reads the values of --hcl-source and --root-module. They
// name a root module and the configuration asset that holds it.
//
// The configuration and the root module in it can be named explicitly, in
// either of two equivalent forms: `CONFIG//DIR`, the way a Terraform module
// source names a directory in a package, or CONFIG with rootModule DIR.
// Giving both is refused. DIR is relative to CONFIG, "." for CONFIG itself.
//
// CONFIG is one of:
//
//   - a local directory: the configuration as it was scanned at exactly
//     that directory. Without DIR, the directory is the root module, and
//     the configuration is found from it: inside a git checkout the
//     repository root, with the directory's path in the repository as the
//     root module; outside one the directory itself, with the root module
//     ".";
//   - a git URL in any spelling git accepts (https://, ssh://, git://, or
//     git@host:org/repo), optionally prefixed with git::: the repository
//     root. A ?ref= query is accepted and ignored, because the identity of
//     a configuration does not include the revision;
//   - the MRN of the configuration's asset, such as
//     //assets.api.mondoo.app/spaces/s/assets/a. Its root module is named
//     with rootModule only, "." without it.
//
// Anything else is an error.
func ParseHclSource(value, rootModule string) (*HclSource, error) {
	value = strings.TrimSpace(value)
	rootModule = strings.TrimSpace(rootModule)
	if value == "" {
		return nil, fmt.Errorf("%w: empty value", ErrInvalidHclSource)
	}

	if strings.HasPrefix(value, subdirSeparator) {
		if strings.Contains(value[len(subdirSeparator):], subdirSeparator) {
			return nil, fmt.Errorf("%w: %q: name the root module in an asset with --root-module", ErrInvalidHclSource, value)
		}
		return parseHclSourceMrn(value, rootModule)
	}

	isURL := strings.Contains(value, "://") || strings.HasPrefix(value, "git::")
	if !isURL {
		src, err := parseHclSourcePath(value, rootModule)
		if src != nil || err != nil {
			return src, err
		}
		// Only the scp-like git form (git@host:org/repo) has no scheme, and
		// it always has a colon.
		if !strings.Contains(value, ":") {
			return nil, fmt.Errorf("%w: %q is not an existing directory, a git URL or an asset MRN", ErrInvalidHclSource, value)
		}
	}

	host, org, repo, dir, hasDir, err := parseGitSource(value)
	if err != nil {
		return nil, fmt.Errorf("%w: %q is not an existing directory, a git URL or an asset MRN: %w", ErrInvalidHclSource, value, err)
	}
	if hasDir && rootModule != "" {
		return nil, errBothRootModuleForms(value)
	}
	if rootModule != "" {
		if dir, err = CleanRootModule(rootModule); err != nil {
			return nil, err
		}
	}
	return &HclSource{
		Form:          HclSourceGit,
		Value:         value,
		PlatformID:    GitPlatformID(host, org, repo, ""),
		RootModuleDir: rootDir(dir),
	}, nil
}

func errBothRootModuleForms(value string) error {
	return fmt.Errorf("%w: %q names the root module after // and --root-module names it again; use one of the two", ErrInvalidRootModule, value)
}

// ErrInvalidRootModule is returned, wrapped, for a root module that is not
// one directory inside the configuration.
var ErrInvalidRootModule = errors.New("invalid --root-module")

// CleanRootModule cleans a root module directory the way --root-modules
// cleans each of its entries: forward slashes, "." for the configuration's
// own directory. It refuses a list, an absolute path and a directory outside
// the configuration.
func CleanRootModule(dir string) (string, error) {
	dir = strings.TrimSpace(dir)
	if strings.Contains(dir, ",") {
		return "", fmt.Errorf("%w: %q: a state or plan comes from one root module, name one directory", ErrInvalidRootModule, dir)
	}
	if dir == "" {
		return ".", nil
	}
	rel := filepath.Clean(filepath.FromSlash(dir))
	if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %q is not inside the configuration; name it relative to the configuration's directory", ErrInvalidRootModule, dir)
	}
	return filepath.ToSlash(rel), nil
}

// parseHclSourcePath reads a local directory. It returns nil and no error
// when the value names no path that exists, so it can still be read as a git
// URL in the scp-like form. The `//` is read before the path is cleaned.
func parseHclSourcePath(value, rootModule string) (*HclSource, error) {
	base, sub, hasSub := strings.Cut(value, subdirSeparator)
	fi, err := os.Stat(base)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidHclSource, err)
	}
	if hasSub && rootModule != "" {
		return nil, errBothRootModuleForms(value)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%w: %q is a file, name the directory of the root module", ErrInvalidHclSource, base)
	}
	abs, err := filepath.Abs(base)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidHclSource, err)
	}

	src := &HclSource{Form: HclSourcePath, Value: abs, Dir: abs, RootModuleDir: "."}
	if hasSub || rootModule != "" {
		if !hasSub {
			sub = rootModule
		}
		// A leading slash after `//` is part of the separator run, not an
		// absolute path: ./infra///live is ./infra and live.
		if hasSub {
			sub = strings.TrimLeft(sub, "/")
		}
		if src.RootModuleDir, err = CleanRootModule(sub); err != nil {
			return nil, err
		}
		if !isDir(filepath.Join(abs, filepath.FromSlash(src.RootModuleDir))) {
			return nil, fmt.Errorf("%w: %q is not a directory in %q", ErrInvalidRootModule, src.RootModuleDir, base)
		}
		src.Value = abs + subdirSeparator + src.RootModuleDir
	} else if gc, found := plugin.ReadGitCheckout(abs); found && gc.RelPath != "" {
		src.Dir = checkoutRoot(abs, gc.RelPath)
		src.RootModuleDir = gc.RelPath
	}
	src.PlatformID, _, _ = PathPlatformID(src.Dir)
	return src, nil
}

// isDir reports whether p is a directory that can be read.
func isDir(p string) bool {
	fi, err := os.Stat(p)
	if err != nil {
		return false
	}
	return fi.IsDir()
}

func parseHclSourceMrn(value, rootModule string) (*HclSource, error) {
	parsed, err := mrn.NewMRN(value)
	if err != nil || !mrn.IsValid(value) || parsed.ServiceName == "" {
		return nil, fmt.Errorf("%w: %q is not a valid MRN", ErrInvalidHclSource, value)
	}
	if id, err := parsed.ResourceID("assets"); err != nil || id == "" {
		return nil, fmt.Errorf("%w: %q is not the MRN of an asset", ErrInvalidHclSource, value)
	}
	dir, err := CleanRootModule(rootModule)
	if err != nil {
		return nil, err
	}
	return &HclSource{Form: HclSourceMrn, Value: value, Mrn: value, RootModuleDir: dir}, nil
}

// parseGitSource splits a git URL into the repository and the directory
// after `//`.
func parseGitSource(value string) (host, org, repo, dir string, hasDir bool, err error) {
	remote := strings.TrimPrefix(value, "git::")
	// Terraform's other forced source types (s3::, gcs::, hg::) are not git
	// repositories, even when the rest reads like one.
	if forced, _, ok := strings.Cut(remote, "::"); ok && !strings.ContainsAny(forced, "/:@") {
		return "", "", "", "", false, errors.New(forced + ":: is not a git source")
	}
	remote, _, _ = strings.Cut(remote, "?")

	start := 0
	if i := strings.Index(remote, "://"); i >= 0 {
		start = i + len("://")
	}
	if j := strings.Index(remote[start:], subdirSeparator); j >= 0 {
		dir = remote[start+j+len(subdirSeparator):]
		remote = remote[:start+j]
		hasDir = true
	}

	// A page of a repository in a browser is not the repository's URL. Its
	// last segment is the directory, which would be read as the repository.
	for _, page := range []string{"/tree/", "/blob/", "/-/"} {
		if strings.Contains(remote, page) {
			return "", "", "", "", false, errors.New("this is the URL of a page, use the repository URL and name the directory after //, as in https://github.com/org/repo//infra")
		}
	}

	host, org, repo, err = plugin.ParseGitRemote(remote)
	if err != nil {
		return "", "", "", "", false, err
	}
	if dir, err = cleanSubdir(dir); err != nil {
		return "", "", "", "", false, err
	}
	return host, org, repo, dir, hasDir, nil
}

// cleanSubdir cleans the directory after `//` in a git URL, with forward
// slashes and without surrounding slashes, "" for the repository root. It
// refuses a directory that leaves the repository.
func cleanSubdir(dir string) (string, error) {
	dir = strings.Trim(filepath.ToSlash(dir), "/")
	if slices.Contains(strings.Split(dir, "/"), "..") {
		return "", errors.New("the directory after // must lie inside the repository")
	}
	if dir == "" {
		return "", nil
	}
	if dir = path.Clean(dir); dir == "." {
		return "", nil
	}
	return dir, nil
}

// rootDir is a root module directory as the configuration scan writes it:
// "." for the scanned directory.
func rootDir(dir string) string {
	if dir == "" {
		return "."
	}
	return dir
}

// PathPlatformID is the platform id of a Terraform asset scanned at path. A
// path inside a git checkout whose remote names a repository is identified
// by the repository and the path in it; any other path by the hash of its
// absolute form. It also returns the checkout the path lies in, if any.
func PathPlatformID(p string) (string, plugin.GitCheckout, bool) {
	absPath, _ := filepath.Abs(p)
	gc, found := plugin.ReadGitCheckout(absPath)
	if found && gc.HasRepository() {
		return gc.PlatformID(platformIDRuntime), gc, found
	}
	return platformIDPrefix + "hash/" + pathHash(absPath), gc, found
}

// platformIDPrefix starts every Terraform platform id.
const platformIDPrefix = "//platformid.api.mondoo.app/runtime/" + platformIDRuntime + "/"

// pathHash is the hex SHA-256 of an absolute path, the part of a hash
// platform id that names the path.
func pathHash(absPath string) string {
	h := sha256.Sum256([]byte(absPath))
	return hex.EncodeToString(h[:])
}

// TiedKind is what a tied platform id identifies: a state or a plan.
type TiedKind string

const (
	// TiedState is the kind of a state's tied platform id.
	TiedState TiedKind = "state"
	// TiedPlan is the kind of a plan's tied platform id.
	TiedPlan TiedKind = "plan"
)

// TiedPlatformID is the stable platform id of a state or plan tied to this
// root module (experimental): the root module and the workspace it belongs
// to. A state file does not record where it came from, so its path id
// changes when the same state is scanned from another machine, checkout or
// file, and stays the same when a different state is saved at that path.
// This id follows the state instead: the same root module and workspace give
// the same id wherever the state is read from. A plan gets an id of its own
// kind, so a plan is never the asset of the state of the same root module.
//
// The root module has one id however it was named. Inside a git checkout the
// id is built from the checkout's root and the root module's path from
// there, so DIR, DIR//SUB and DIR with root module SUB naming one directory
// give one id, and a git URL naming it gives the id of a checkout of that
// repository:
//
//	//platformid.api.mondoo.app/runtime/terraform/state/domain/<host>/org/<org>/repo/<repo>/workspace/<workspace>/root/<dir>
//
// A checkout whose remote names no repository is identified by the hash of
// its root's absolute path, and a directory outside any checkout by the hash
// of its own absolute path, with the root module relative to it. Both are
// stable on one machine only:
//
//	//platformid.api.mondoo.app/runtime/terraform/state/hash/<sha256>/workspace/<workspace>/root/<dir>
//
// The MRN of the configuration's asset is carried as given, without its
// leading //, with the root module relative to that asset:
//
//	//platformid.api.mondoo.app/runtime/terraform/state/mrn/<mrn>/workspace/<workspace>/root/<dir>
//
// A plan has plan in place of state. The workspace precedes the root module
// because it never holds a slash. An empty workspace is the default one. The
// result is empty for a git URL that does not parse, which ParseHclSource
// does not return.
func (s *HclSource) TiedPlatformID(kind TiedKind, workspace string) string {
	if s == nil {
		return ""
	}
	if workspace == "" {
		workspace = DefaultWorkspace
	}
	var anchor, root string
	switch s.Form {
	case HclSourceMrn:
		anchor, root = "mrn/"+strings.TrimPrefix(s.Mrn, subdirSeparator), s.RootModuleDir
	case HclSourceGit:
		host, org, repo, _, _, err := parseGitSource(s.Value)
		if err != nil {
			return ""
		}
		anchor, root = gitAnchor(host, org, repo), s.RootModuleDir
	case HclSourcePath:
		anchor, root = pathAnchor(s.Dir, s.RootModuleDir)
	default:
		return ""
	}
	return platformIDPrefix + string(kind) + "/" + anchor + "/workspace/" + workspace + "/root/" + rootDir(root)
}

func gitAnchor(host, org, repo string) string {
	return "domain/" + host + "/org/" + org + "/repo/" + repo
}

// pathAnchor is the anchor of a local configuration directory and the root
// module relative to that anchor. Inside a git checkout the anchor is the
// checkout's root, named by its repository when its remote names one and by
// the hash of its absolute path otherwise; outside one it is the directory
// itself, by the hash of its path.
func pathAnchor(dir, rootModuleDir string) (string, string) {
	gc, found := plugin.ReadGitCheckout(dir)
	if !found {
		return "hash/" + pathHash(dir), rootModuleDir
	}
	root := path.Join(gc.RelPath, rootModuleDir)
	if gc.HasRepository() {
		return gitAnchor(gc.Host, gc.Org, gc.Repo), root
	}
	return "hash/" + pathHash(checkoutRoot(dir, gc.RelPath)), root
}

// checkoutRoot is the root of the git checkout that dir lies in at relPath,
// spelled from dir so that it stays absolute and unresolved like dir.
func checkoutRoot(dir, relPath string) string {
	if relPath == "" {
		return dir
	}
	return filepath.Join(dir, strings.Repeat(".."+string(filepath.Separator), strings.Count(relPath, "/")+1))
}

// GitPlatformID is the platform id of a Terraform asset for a directory of a
// repository, the repository root when dir is empty.
func GitPlatformID(host, org, repo, dir string) string {
	return plugin.GitCheckout{Host: host, Org: org, Repo: repo, RelPath: dir}.PlatformID(platformIDRuntime)
}

// ValidateWorkspace checks a workspace name the way Terraform and OpenTofu do
// when one is created: it must not be empty and must be a URL path segment
// that needs no escaping, so it holds no path separator.
func ValidateWorkspace(name string) error {
	if name == "" || url.PathEscape(name) != name {
		return fmt.Errorf("invalid --workspace %q: the name must contain only URL safe characters and no path separators", name)
	}
	return nil
}

// readHclSourceOptions reads the root module and the workspace of a state or
// plan connection. Without a workspace option the workspace is the default
// one.
func readHclSourceOptions(cc *inventory.Config) (*HclSource, string, error) {
	workspace := cc.Options[OptionWorkspace]
	if workspace == "" {
		workspace = DefaultWorkspace
	}
	if err := ValidateWorkspace(workspace); err != nil {
		return nil, "", err
	}
	value, ok := cc.Options[OptionHclSource]
	if !ok {
		if cc.Options[OptionRootModule] != "" {
			return nil, "", fmt.Errorf("%w: it names a root module in the configuration that --hcl-source names, and none was named", ErrInvalidRootModule)
		}
		return nil, workspace, nil
	}
	src, err := ParseHclSource(value, cc.Options[OptionRootModule])
	if err != nil {
		return nil, "", err
	}
	return src, workspace, nil
}

// TargetStub is the configuration's asset as the other end of a
// relationship: its MRN, or the platform id a configuration scan gives.
func (s *HclSource) TargetStub() *inventory.Asset {
	if s.Form == HclSourceMrn {
		return &inventory.Asset{Mrn: s.Mrn}
	}
	return &inventory.Asset{PlatformIds: []string{s.PlatformID}}
}

// Relationship is the relationship from the state or plan resource on the
// carrying asset to the root module resource on the configuration's asset.
// It carries no kind.
func (s *HclSource) Relationship(fromType, fromID string) *inventory.AssetRelationship {
	return &inventory.AssetRelationship{
		Asset:            s.TargetStub(),
		ResourceType:     RootModuleResourceType,
		ResourceId:       RootModuleResourceID(s.RootModuleDir),
		FromResourceType: fromType,
		FromResourceId:   fromID,
	}
}

// Asset is the configuration's asset with the connection that scans it, for
// a local directory. A git URL and an MRN carry no connection this provider
// can open, so they have none and the result is nil.
func (s *HclSource) Asset(dialect Dialect) *inventory.Asset {
	if s == nil || s.Form != HclSourcePath {
		return nil
	}
	return &inventory.Asset{
		PlatformIds: []string{s.PlatformID},
		Connections: []*inventory.Config{{
			Type: HclConnectionType,
			Options: map[string]string{
				"path":        s.Dir,
				OptionDialect: string(dialect),
			},
		}},
	}
}
