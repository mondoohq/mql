// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"path/filepath"
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/ansible/connection"
	"go.mondoo.com/mql/providers/ansible/play"
	"go.mondoo.com/mql/providers/ansible/project"
	"go.mondoo.com/mql/types"
)

// ansibleProject returns the parsed project model, or nil when the provider is
// connected to a single playbook file rather than a directory.
func ansibleProject(runtime *plugin.Runtime) *project.Project {
	conn, ok := runtime.Connection.(*connection.AnsibleConnection)
	if !ok {
		return nil
	}
	return conn.Project()
}

func initAnsibleProject(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if _, ok := args["path"]; ok {
		return args, nil, nil
	}
	path := ""
	if proj := ansibleProject(runtime); proj != nil {
		path = proj.Root
	}
	args["path"] = llx.StringData(path)
	return args, nil, nil
}

func (r *mqlAnsibleProject) playbooks() ([]any, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil {
		return []any{}, nil
	}
	out := make([]any, 0, len(proj.Playbooks))
	for _, pf := range proj.Playbooks {
		mqlPb, err := newMqlAnsiblePlaybook(r.MqlRuntime, pf.Path, pf.Plays)
		if err != nil {
			return nil, err
		}
		mqlPb.parseErr = pf.Err
		out = append(out, mqlPb)
	}
	return out, nil
}

func (r *mqlAnsibleProject) roles() ([]any, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil {
		return []any{}, nil
	}
	out := make([]any, 0, len(proj.Roles))
	for _, role := range proj.Roles {
		mqlRole, err := newMqlAnsibleRole(r.MqlRuntime, role)
		if err != nil {
			return nil, err
		}
		out = append(out, mqlRole)
	}
	return out, nil
}

func (r *mqlAnsibleProject) inventory() (*mqlAnsibleInventory, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil || proj.Inventory == nil {
		r.Inventory.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(r.MqlRuntime, "ansible.inventory", map[string]*llx.RawData{
		"__id": llx.StringData(proj.Root + "/inventory"),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAnsibleInventory), nil
}

func (r *mqlAnsibleProject) requirements() (*mqlAnsibleGalaxyRequirements, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil || proj.Requirements == nil {
		r.Requirements.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(r.MqlRuntime, "ansible.galaxy.requirements", map[string]*llx.RawData{
		"__id": llx.StringData(proj.Requirements.Path),
		"path": llx.StringData(proj.Requirements.Path),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAnsibleGalaxyRequirements), nil
}

func (r *mqlAnsibleProject) collections() ([]any, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil {
		return []any{}, nil
	}
	out := make([]any, 0, len(proj.Collections))
	for _, c := range proj.Collections {
		res, err := CreateResource(r.MqlRuntime, "ansible.collection", map[string]*llx.RawData{
			"__id":      llx.StringData(c.Path),
			"name":      llx.StringData(c.Name),
			"namespace": llx.StringData(c.Namespace),
			"version":   llx.StringData(c.Version),
			"path":      llx.StringData(c.Path),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlAnsibleProject) plugins() ([]any, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil {
		return []any{}, nil
	}
	out := make([]any, 0, len(proj.Plugins))
	for _, p := range proj.Plugins {
		res, err := CreateResource(r.MqlRuntime, "ansible.plugin", map[string]*llx.RawData{
			"__id": llx.StringData(p.Path),
			"name": llx.StringData(p.Name),
			"type": llx.StringData(p.Type),
			"path": llx.StringData(p.Path),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlAnsibleProject) manifest() (*mqlAnsibleGalaxyManifest, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj != nil && proj.ManifestErr != nil {
		return nil, llx.MalformedData(proj.ManifestErr)
	}
	if proj == nil || proj.Manifest == nil {
		r.Manifest.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	m := proj.Manifest
	deps := make(map[string]any, len(m.Dependencies))
	for name, version := range m.Dependencies {
		deps[name] = version
	}
	res, err := CreateResource(r.MqlRuntime, "ansible.galaxy.manifest", map[string]*llx.RawData{
		"__id":          llx.StringData(m.Path),
		"path":          llx.StringData(m.Path),
		"namespace":     llx.StringData(m.Namespace),
		"name":          llx.StringData(m.Name),
		"version":       llx.StringData(m.Version),
		"description":   llx.StringData(m.Description),
		"authors":       llx.ArrayData(convert.SliceAnyToInterface(m.Authors), types.String),
		"license":       llx.ArrayData(convert.SliceAnyToInterface(m.License), types.String),
		"licenseFile":   llx.StringData(m.LicenseFile),
		"repository":    llx.StringData(m.Repository),
		"homepage":      llx.StringData(m.Homepage),
		"issues":        llx.StringData(m.Issues),
		"documentation": llx.StringData(m.Documentation),
		"tags":          llx.ArrayData(convert.SliceAnyToInterface(m.Tags), types.String),
		"dependencies":  llx.MapData(deps, types.String),
		"buildIgnore":   llx.ArrayData(convert.SliceAnyToInterface(m.BuildIgnore), types.String),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAnsibleGalaxyManifest), nil
}

func (r *mqlAnsibleProject) lintConfig() (string, error) {
	if proj := ansibleProject(r.MqlRuntime); proj != nil {
		return proj.LintConfig, nil
	}
	return "", nil
}

func (r *mqlAnsibleProject) requiresAnsible() (string, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj != nil && proj.RequiresAnsibleErr != nil {
		return "", llx.MalformedData(proj.RequiresAnsibleErr)
	}
	if proj == nil || proj.RequiresAnsible == nil {
		r.RequiresAnsible.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *proj.RequiresAnsible, nil
}

func (r *mqlAnsibleProject) executionEnvironment() (*mqlAnsibleProjectExecutionEnvironment, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj != nil && proj.ExecutionEnvironmentErr != nil {
		return nil, llx.MalformedData(proj.ExecutionEnvironmentErr)
	}
	if proj == nil || proj.ExecutionEnvironment == nil {
		r.ExecutionEnvironment.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	ee := proj.ExecutionEnvironment
	galaxy := &llx.RawData{Type: types.Dict}
	if ee.GalaxyRequirements != nil {
		galaxy = dictData(ee.GalaxyRequirements)
	}
	res, err := CreateResource(r.MqlRuntime, "ansible.project.executionEnvironment", map[string]*llx.RawData{
		"__id":                   llx.StringData(ee.Path),
		"path":                   llx.StringData(ee.Path),
		"version":                llx.IntData(int64(ee.Version)),
		"baseImage":              llx.StringData(ee.BaseImage),
		"ansibleCore":            llx.StringData(ee.AnsibleCore),
		"ansibleRunner":          llx.StringData(ee.AnsibleRunner),
		"pythonRequirementsFile": llx.StringData(ee.PythonRequirementsFile),
		"pythonRequirements":     llx.ArrayData(convert.SliceAnyToInterface(ee.PythonRequirements), types.String),
		"systemRequirementsFile": llx.StringData(ee.SystemRequirementsFile),
		"systemRequirements":     llx.ArrayData(convert.SliceAnyToInterface(ee.SystemRequirements), types.String),
		"galaxyRequirementsFile": llx.StringData(ee.GalaxyRequirementsFile),
		"galaxyRequirements":     galaxy,
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAnsibleProjectExecutionEnvironment), nil
}

func (r *mqlAnsibleProject) navigator() (*mqlAnsibleProjectNavigator, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj != nil && proj.NavigatorErr != nil {
		return nil, llx.MalformedData(proj.NavigatorErr)
	}
	if proj == nil || proj.Navigator == nil {
		r.Navigator.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	nav := proj.Navigator
	res, err := CreateResource(r.MqlRuntime, "ansible.project.navigator", map[string]*llx.RawData{
		"__id":                        llx.StringData(nav.Path),
		"path":                        llx.StringData(nav.Path),
		"executionEnvironmentImage":   llx.StringData(nav.ExecutionEnvironmentImage),
		"executionEnvironmentEnabled": llx.BoolDataPtr(nav.ExecutionEnvironmentEnabled),
		"pullPolicy":                  llx.StringData(nav.PullPolicy),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAnsibleProjectNavigator), nil
}

func (r *mqlAnsibleProject) lint() (*mqlAnsibleProjectLint, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj != nil && proj.LintErr != nil {
		return nil, llx.MalformedData(proj.LintErr)
	}
	if proj == nil || proj.Lint == nil {
		r.Lint.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cfg := proj.Lint
	res, err := CreateResource(r.MqlRuntime, "ansible.project.lint", map[string]*llx.RawData{
		"__id":         llx.StringData(cfg.Path),
		"path":         llx.StringData(cfg.Path),
		"profile":      llx.StringDataPtr(cfg.Profile),
		"skipList":     llx.ArrayData(convert.SliceAnyToInterface(cfg.SkipList), types.String),
		"warnList":     llx.ArrayData(convert.SliceAnyToInterface(cfg.WarnList), types.String),
		"excludePaths": llx.ArrayData(convert.SliceAnyToInterface(cfg.ExcludePaths), types.String),
		"offline":      llx.BoolDataPtr(cfg.Offline),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAnsibleProjectLint), nil
}

func (r *mqlAnsibleProject) moleculeScenarios() ([]any, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil {
		return []any{}, nil
	}
	return convert.SliceAnyToInterface(proj.MoleculeScenarios), nil
}

func (r *mqlAnsibleProject) config() (*mqlAnsibleConfig, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil || proj.Config == nil {
		r.Config.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cfg := proj.Config
	sections := make(map[string]any, len(cfg.Sections))
	for name, kv := range cfg.Sections {
		sections[name] = kv
	}
	res, err := CreateResource(r.MqlRuntime, "ansible.config", map[string]*llx.RawData{
		"__id":            llx.StringData(cfg.Path),
		"path":            llx.StringData(cfg.Path),
		"sections":        dictMapData(sections),
		"hostKeyChecking": llx.BoolData(cfg.HostKeyChecking),
		"become":          llx.BoolData(cfg.Become),
		"becomeUser":      llx.StringData(cfg.BecomeUser),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAnsibleConfig), nil
}

func (r *mqlAnsibleProject) vault() (*mqlAnsibleVault, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil {
		r.Vault.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(r.MqlRuntime, "ansible.vault", map[string]*llx.RawData{
		"__id": llx.StringData(proj.Root + "/vault"),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAnsibleVault), nil
}

// --- ansible.playbook ---

type mqlAnsiblePlaybookInternal struct {
	playbook play.Playbook
	baseDir  string
	// parseErr is set when the file looks like a playbook but does not decode.
	parseErr error
}

func newMqlAnsiblePlaybook(runtime *plugin.Runtime, path string, playbook play.Playbook) (*mqlAnsiblePlaybook, error) {
	res, err := CreateResource(runtime, "ansible.playbook", map[string]*llx.RawData{
		"__id": llx.StringData(path),
		"path": llx.StringData(path),
	})
	if err != nil {
		return nil, err
	}
	mqlPb := res.(*mqlAnsiblePlaybook)
	mqlPb.playbook = playbook
	mqlPb.baseDir = filepath.Dir(path)
	return mqlPb, nil
}

func (r *mqlAnsiblePlaybook) plays() ([]any, error) {
	if r.parseErr != nil {
		return nil, llx.MalformedData(r.parseErr)
	}
	return newMqlAnsiblePlays(r.MqlRuntime, r.MqlID()+"/", r.baseDir, r.playbook)
}

// --- ansible.role ---

type mqlAnsibleRoleInternal struct {
	role *project.Role
}

func newMqlAnsibleRole(runtime *plugin.Runtime, role *project.Role) (*mqlAnsibleRole, error) {
	res, err := CreateResource(runtime, "ansible.role", map[string]*llx.RawData{
		"__id":              llx.StringData(role.Path),
		"name":              llx.StringData(role.Name),
		"path":              llx.StringData(role.Path),
		"defaults":          malformedOr(role.DefaultsErr, types.Map(types.String, types.Dict), func() *llx.RawData { return dictMapData(role.Defaults) }),
		"vars":              malformedOr(role.VarsErr, types.Map(types.String, types.Dict), func() *llx.RawData { return dictMapData(role.Vars) }),
		"argumentSpecs":     dictData(role.ArgumentSpecs),
		"templates":         llx.ArrayData(convert.SliceAnyToInterface(role.Templates), types.String),
		"files":             llx.ArrayData(convert.SliceAnyToInterface(role.Files), types.String),
		"moleculeScenarios": llx.ArrayData(convert.SliceAnyToInterface(role.MoleculeScenarios), types.String),
	})
	if err != nil {
		return nil, err
	}
	mqlRole := res.(*mqlAnsibleRole)
	mqlRole.role = role
	return mqlRole, nil
}

func (r *mqlAnsibleRole) tasks() ([]any, error) {
	// role is nil when the resource was instantiated bare (e.g. a top-level
	// `ansible.role` query, or recording replay) rather than through
	// newMqlAnsibleRole. Guard before dereferencing, matching the sibling
	// ansible.play / ansible.task accessors.
	if r.role == nil {
		return []any{}, nil
	}
	if r.role.TasksErr != nil {
		return nil, llx.MalformedData(r.role.TasksErr)
	}
	return newMqlAnsibleTasks(r.MqlRuntime, r.MqlID(), "tasks", []string{filepath.Join(r.role.Path, "tasks"), r.role.Path}, r.role.Tasks)
}

func (r *mqlAnsibleRole) handlers() ([]any, error) {
	if r.role == nil {
		return []any{}, nil
	}
	if r.role.HandlersErr != nil {
		return nil, llx.MalformedData(r.role.HandlersErr)
	}
	return newMqlAnsibleHandlers(r.MqlRuntime, r.MqlID(), r.role.Handlers)
}

func (r *mqlAnsibleRole) meta() (*mqlAnsibleRoleMeta, error) {
	if r.role != nil && r.role.MetaErr != nil {
		return nil, llx.MalformedData(r.role.MetaErr)
	}
	if r.role == nil || r.role.Meta == nil {
		r.Meta.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	meta := r.role.Meta
	res, err := CreateResource(r.MqlRuntime, "ansible.role.meta", map[string]*llx.RawData{
		"__id":              llx.StringData(r.MqlID() + "/meta"),
		"minAnsibleVersion": llx.StringData(meta.MinAnsibleVersion),
		"galaxyInfo":        dictData(meta.GalaxyInfo),
		"dependencies":      llx.ArrayData(convert.SliceAnyToInterface(meta.Dependencies), types.String),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAnsibleRoleMeta), nil
}

func (r *mqlAnsibleRole) dependencies() ([]any, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil || r.role == nil {
		return []any{}, nil
	}
	if r.role.MetaErr != nil {
		return nil, llx.MalformedData(r.role.MetaErr)
	}
	return newMqlAnsibleRoleRefs(r.MqlRuntime, proj, r.role.DependencyNames)
}

// newMqlAnsibleRoleRefs resolves role names to their role resources, dropping
// names that do not match a role in the project. Roles are keyed by path, so a
// referenced role shares the same resource instance as its definition.
func newMqlAnsibleRoleRefs(runtime *plugin.Runtime, proj *project.Project, names []string) ([]any, error) {
	out := []any{}
	for _, name := range names {
		role := proj.RoleByName(name)
		if role == nil {
			continue
		}
		mqlRole, err := newMqlAnsibleRole(runtime, role)
		if err != nil {
			return nil, err
		}
		out = append(out, mqlRole)
	}
	return out, nil
}

// malformedOr returns a null of type t carrying a MalformedData error when err
// is set, and the value built by data otherwise.
func malformedOr(err error, t types.Type, data func() *llx.RawData) *llx.RawData {
	if err != nil {
		return &llx.RawData{Type: t, Error: llx.MalformedData(err)}
	}
	return data()
}

// --- ansible.inventory ---

func (r *mqlAnsibleInventory) groups() ([]any, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil || proj.Inventory == nil {
		return []any{}, nil
	}
	if proj.Inventory.Err != nil {
		return nil, llx.MalformedData(proj.Inventory.Err)
	}
	out := make([]any, 0, len(proj.Inventory.Groups))
	for _, g := range proj.Inventory.Groups {
		res, err := CreateResource(r.MqlRuntime, "ansible.inventory.group", map[string]*llx.RawData{
			"__id":     llx.StringData(proj.Root + "/group/" + g.Name),
			"name":     llx.StringData(g.Name),
			"hosts":    llx.ArrayData(convert.SliceAnyToInterface(g.Hosts), types.String),
			"children": llx.ArrayData(convert.SliceAnyToInterface(g.Children), types.String),
			"vars":     dictMapData(g.Vars),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlAnsibleInventory) hosts() ([]any, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil || proj.Inventory == nil {
		return []any{}, nil
	}
	if proj.Inventory.Err != nil {
		return nil, llx.MalformedData(proj.Inventory.Err)
	}
	out := make([]any, 0, len(proj.Inventory.Hosts))
	for _, h := range proj.Inventory.Hosts {
		res, err := CreateResource(r.MqlRuntime, "ansible.inventory.host", map[string]*llx.RawData{
			"__id":   llx.StringData(proj.Root + "/host/" + h.Name),
			"name":   llx.StringData(h.Name),
			"groups": llx.ArrayData(convert.SliceAnyToInterface(h.Groups), types.String),
			"vars":   dictMapData(h.Vars),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// --- ansible.galaxy.requirements ---

func (r *mqlAnsibleGalaxyRequirements) roles() ([]any, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil || proj.Requirements == nil {
		return []any{}, nil
	}
	out := make([]any, 0, len(proj.Requirements.Roles))
	for i, role := range proj.Requirements.Roles {
		res, err := CreateResource(r.MqlRuntime, "ansible.galaxy.role", map[string]*llx.RawData{
			"__id":    llx.StringData(r.MqlID() + "/role[" + strconv.Itoa(i) + "]"),
			"name":    llx.StringData(role.Name),
			"src":     llx.StringData(role.Src),
			"version": llx.StringData(role.Version),
			"scm":     llx.StringData(role.SCM),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlAnsibleGalaxyRequirements) collections() ([]any, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil || proj.Requirements == nil {
		return []any{}, nil
	}
	out := make([]any, 0, len(proj.Requirements.Collections))
	for i, col := range proj.Requirements.Collections {
		res, err := CreateResource(r.MqlRuntime, "ansible.galaxy.collection", map[string]*llx.RawData{
			"__id":    llx.StringData(r.MqlID() + "/collection[" + strconv.Itoa(i) + "]"),
			"name":    llx.StringData(col.Name),
			"version": llx.StringData(col.Version),
			"source":  llx.StringData(col.Source),
			"type":    llx.StringData(col.Type),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// --- ansible.vault ---

func (r *mqlAnsibleVault) files() ([]any, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil {
		return []any{}, nil
	}
	out := make([]any, 0, len(proj.VaultFiles))
	for _, vf := range proj.VaultFiles {
		res, err := CreateResource(r.MqlRuntime, "ansible.vault.file", map[string]*llx.RawData{
			"__id":    llx.StringData(vf.Path),
			"path":    llx.StringData(vf.Path),
			"format":  llx.StringData(vf.Format),
			"cipher":  llx.StringData(vf.Cipher),
			"vaultId": llx.StringData(vf.VaultID),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlAnsibleVault) variables() ([]any, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil {
		return []any{}, nil
	}
	out := make([]any, 0, len(proj.VaultVars))
	for _, vv := range proj.VaultVars {
		res, err := CreateResource(r.MqlRuntime, "ansible.vault.variable", map[string]*llx.RawData{
			"__id":    llx.StringData(vv.Path + "#" + vv.ID),
			"key":     llx.StringData(vv.Key),
			"file":    llx.StringData(vv.Path),
			"format":  llx.StringData(vv.Format),
			"cipher":  llx.StringData(vv.Cipher),
			"vaultId": llx.StringData(vv.VaultID),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}
