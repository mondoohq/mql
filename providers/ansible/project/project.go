// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package project loads an Ansible project directory — playbooks, roles,
// inventory, Galaxy requirements, ansible.cfg, and vault-encrypted files — into
// a static model for analysis, without executing anything against an inventory.
package project

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"go.mondoo.com/mql/providers/ansible/play"
	"gopkg.in/yaml.v3"
)

// Project is the static model of an Ansible project directory.
type Project struct {
	Root              string
	Playbooks         []*PlaybookFile
	Roles             []*Role
	Inventory         *Inventory
	Requirements      *Requirements
	Config            *Config
	VaultFiles        []*VaultFile
	VaultVars         []*VaultVariable
	Plugins           []*Plugin
	Collections       []*VendoredCollection
	Manifest          *Manifest
	LintConfig        string
	MoleculeScenarios []string

	// RequiresAnsible is requires_ansible from meta/runtime.yml, nil when
	// the file or the key is absent.
	RequiresAnsible      *string
	ExecutionEnvironment *ExecutionEnvironment
	Navigator            *Navigator
	Lint                 *LintConfig

	// Errors from metadata files that exist but do not parse. They are
	// reported on the field the file feeds, so one malformed file does not
	// fail the whole project.
	ManifestErr             error
	RequiresAnsibleErr      error
	ExecutionEnvironmentErr error
	NavigatorErr            error
	LintErr                 error
}

// PlaybookFile pairs a playbook file path with its parsed plays. Err is set
// when the file looks like a playbook but does not decode, for example a
// duplicate mapping key, which yaml.v3 rejects.
type PlaybookFile struct {
	Path  string
	Plays play.Playbook
	Err   error
}

// Load walks an Ansible project directory and assembles its static model. A
// missing or unreadable artifact (no roles/, no inventory, etc.) is not an
// error — the corresponding field is simply left empty.
func Load(root string) (*Project, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		abs = root
	}

	p := &Project{Root: abs}

	if cfg := loadConfig(filepath.Join(abs, "ansible.cfg")); cfg != nil {
		p.Config = cfg
	}

	roles, err := loadRoles(filepath.Join(abs, "roles"))
	if err != nil {
		return nil, err
	}
	p.Roles = roles

	inv, err := loadInventory(abs)
	if err != nil {
		return nil, err
	}
	p.Inventory = inv

	req, err := loadRequirements(abs)
	if err != nil {
		return nil, err
	}
	p.Requirements = req

	pbs, err := loadPlaybooks(abs)
	if err != nil {
		return nil, err
	}
	p.Playbooks = pbs

	vault, err := detectVaultFiles(abs)
	if err != nil {
		return nil, err
	}
	p.VaultFiles = vault

	vaultVars, err := detectInlineVaultVars(abs)
	if err != nil {
		return nil, err
	}
	p.VaultVars = vaultVars

	plugins, err := loadPlugins(abs)
	if err != nil {
		return nil, err
	}
	p.Plugins = plugins

	collections, err := loadVendoredCollections(abs)
	if err != nil {
		return nil, err
	}
	p.Collections = collections

	p.Manifest, p.ManifestErr = loadManifest(abs)
	p.RequiresAnsible, p.RequiresAnsibleErr = loadRequiresAnsible(abs)
	p.ExecutionEnvironment, p.ExecutionEnvironmentErr = loadExecutionEnvironment(abs)
	p.Navigator, p.NavigatorErr = loadNavigator(abs)
	p.Lint, p.LintErr = loadLintConfig(abs)
	p.LintConfig = firstExisting(lintConfigPaths(abs)...)
	p.MoleculeScenarios = loadMoleculeScenarios(abs)

	return p, nil
}

// loadMoleculeScenarios returns the names of the Molecule scenarios under
// <dir>/molecule/, as a signal of test maturity. A scenario is a subdirectory
// holding a molecule.yml, which is how Molecule finds them, so a shared
// directory such as molecule/resources/ is not counted.
func loadMoleculeScenarios(dir string) []string {
	base := filepath.Join(dir, "molecule")
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	var scenarios []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if firstExisting(
			filepath.Join(base, e.Name(), "molecule.yml"),
			filepath.Join(base, e.Name(), "molecule.yaml"),
		) != "" {
			scenarios = append(scenarios, e.Name())
		}
	}
	sort.Strings(scenarios)
	return scenarios
}

// RoleByName returns the role with the given name, or nil. Role references in
// plays and meta dependencies resolve through this.
func (p *Project) RoleByName(name string) *Role {
	for _, r := range p.Roles {
		if r.Name == name {
			return r
		}
	}
	return nil
}

// loadPlaybooks collects playbook files from the project root and a top-level
// playbooks/ directory. A YAML file counts as a playbook when at least one
// top-level entry carries a `hosts:` or `import_playbook:` key, which keeps
// task files and var files from being mistaken for playbooks.
//
// Discovery deliberately stays at these two directories. Deeper trees hold
// files that pass the `hosts:` test without being project playbooks: Molecule
// converge/verify playbooks, roles/*/tests/test.yml, and playbooks vendored
// inside collections.
func loadPlaybooks(root string) ([]*PlaybookFile, error) {
	out := []*PlaybookFile{}
	seen := map[string]bool{}

	for _, dir := range []string{root, filepath.Join(root, "playbooks")} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue // directory may not exist; that's fine
		}
		for _, e := range entries {
			if e.IsDir() || !isYAMLFile(e.Name()) || isRequirementsFile(e.Name()) {
				continue
			}
			full := filepath.Join(dir, e.Name())
			if seen[full] {
				continue
			}
			data, err := os.ReadFile(full)
			if err != nil || isVaultEncrypted(data) || !LooksLikePlaybook(data) {
				continue
			}
			seen[full] = true
			pb, err := play.DecodePlaybook(data)
			if err != nil {
				out = append(out, &PlaybookFile{Path: full, Err: parseError(full, err)})
				continue
			}
			out = append(out, &PlaybookFile{Path: full, Plays: pb})
		}
	}
	return out, nil
}

// LooksLikePlaybook reports whether the YAML is a list whose entries look like
// plays (have a `hosts:` selector or an `import_playbook:` statement, short or
// fully qualified).
//
// It reads the YAML node tree rather than decoding into Go values, so a
// playbook with a defect that fails the decode (a duplicate key, a keyword of
// the wrong shape) is still recognized and its error can be reported.
//
// Exported because the connection applies the same rule to a single playbook
// file it was handed directly. The two have to agree: a file this says no to
// must not become an asset on one path and be skipped on the other.
func LooksLikePlaybook(data []byte) bool {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return false
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return false
	}
	seq := doc.Content[0]
	if seq.Kind != yaml.SequenceNode {
		return false
	}
	for _, item := range seq.Content {
		if item.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(item.Content); i += 2 {
			switch item.Content[i].Value {
			case "hosts", "import_playbook", "ansible.builtin.import_playbook", "ansible.legacy.import_playbook":
				return true
			}
		}
	}
	return false
}

func isYAMLFile(name string) bool {
	ext := filepath.Ext(name)
	return ext == ".yml" || ext == ".yaml"
}

func isRequirementsFile(name string) bool {
	return name == "requirements.yml" || name == "requirements.yaml"
}

// firstExisting returns the first path in candidates that exists, or "".
func firstExisting(candidates ...string) string {
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

// WithinRoot reports whether path, with symlinks resolved, stays inside root.
// A path that does not exist is not within root.
func WithinRoot(root, path string) bool {
	return withinRoot(root, path)
}

// withinRoot reports whether path, with symlinks resolved, stays inside root.
// It keeps inventory and variable files from reading targets outside the
// project tree via a symlink.
func withinRoot(root, path string) bool {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		realRoot = filepath.Clean(root)
	}
	realPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	// filepath.Rel needs both paths in the same form, and a relative root
	// (the connection's path as given) would fail against an absolute path.
	if realRoot, err = filepath.Abs(realRoot); err != nil {
		return false
	}
	if realPath, err = filepath.Abs(realPath); err != nil {
		return false
	}
	rel, err := filepath.Rel(realRoot, realPath)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}

// readProjectFile reads a regular file that stays inside root once symlinks
// are resolved. The second result is false when the file is absent, is not a
// regular file, escapes the project, or cannot be read.
func readProjectFile(root, path string) ([]byte, bool) {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || !withinRoot(root, path) {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	return data, true
}

// scalarText renders a decoded YAML scalar as text. The second result is
// false for null, mappings and lists.
func scalarText(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case int:
		return strconv.Itoa(x), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case uint64:
		return strconv.FormatUint(x, 10), true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(x), true
	}
	return "", false
}

// stringList normalizes a value written either as one scalar or as a list of
// scalars into a list of strings. Entries that are not scalars are skipped.
func stringList(v any) []string {
	switch x := v.(type) {
	case nil:
		return nil
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			if s, ok := scalarText(e); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		if s, ok := scalarText(x); ok {
			return []string{s}
		}
	}
	return nil
}
