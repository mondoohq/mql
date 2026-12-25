// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/ansible/connection"
	"go.mondoo.com/mql/providers/ansible/play"
	"go.mondoo.com/mql/providers/ansible/project"
	"go.mondoo.com/mql/types"
)

func (r *mqlAnsible) id() (string, error) {
	return "ansible", nil
}

func (r *mqlAnsible) plays() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AnsibleConnection)
	return newMqlAnsiblePlays(r.MqlRuntime, "", conn.BaseDir(), conn.Playbook())
}

func newMqlAnsiblePlays(runtime *plugin.Runtime, parentID, baseDir string, playbook play.Playbook) ([]any, error) {
	plays := make([]any, 0, len(playbook))
	for i, p := range playbook {
		id := parentID + "play[" + strconv.Itoa(i) + "]"
		mqlPlay, err := newMqlAnsiblePlay(runtime, id, baseDir, p)
		if err != nil {
			return nil, err
		}
		plays = append(plays, mqlPlay)
	}
	return plays, nil
}

func newMqlAnsiblePlay(runtime *plugin.Runtime, id, baseDir string, p *play.Play) (*mqlAnsiblePlay, error) {
	res, err := CreateResource(runtime, "ansible.play", map[string]*llx.RawData{
		"__id":              llx.StringData(id),
		"name":              llx.StringData(p.Name),
		"line":              llx.IntData(int64(p.Line)),
		"hosts":             dictData(p.Hosts),
		"remoteUser":        llx.StringData(p.RemoteUser),
		"become":            flagData(p.Become),
		"becomeDeclared":    llx.BoolData(p.Become.Set),
		"becomeUser":        llx.StringData(p.BecomeUser),
		"becomeMethod":      llx.StringData(p.BecomeMethod),
		"becomeFlags":       llx.StringData(p.BecomeFlags),
		"serial":            dictData(p.Serial),
		"strategy":          llx.StringData(p.Strategy),
		"maxFailPercentage": maxFailPercentageData(p),
		"ignoreUnreachable": flagData(p.IgnoreUnreachable),
		"anyErrorsFatal":    flagData(p.AnyErrorsFatal),
		"gatherFacts":       llx.StringData(p.GatherFacts),
		"vars":              dictMapData(p.Vars),
		"tags":              llx.ArrayData(convert.SliceAnyToInterface(p.Tags), types.String),
		"roles":             llx.ArrayData(convert.SliceAnyToInterface(p.RoleNames()), types.String),
		"varsFiles":         llx.ArrayData(convert.SliceAnyToInterface(p.VarsFiles), types.String),
		"varsPrompt":        llx.ArrayData(dictSlice(p.VarsPrompt), types.Dict),
		"environment":       environmentData(p.Environment),
		"collections":       llx.ArrayData(convert.SliceAnyToInterface(p.Collections), types.String),
		"importPlaybook":    llx.StringData(p.ImportPlaybook),
	})
	if err != nil {
		return nil, err
	}
	mqlPlay := res.(*mqlAnsiblePlay)
	mqlPlay.play = p
	mqlPlay.baseDir = baseDir
	return mqlPlay, nil
}

type mqlAnsiblePlayInternal struct {
	play    *play.Play
	baseDir string
}

// maxFailPercentageData returns the play's max_fail_percentage, null when the
// play sets none (Ansible then applies no limit) or sets a value that is not
// a number.
func maxFailPercentageData(p *play.Play) *llx.RawData {
	v, ok := p.MaxFailPercentageValue()
	if !ok {
		return &llx.RawData{Type: types.Int}
	}
	return llx.IntData(v)
}

// importedPlaybook resolves a play-level import_playbook to the parsed
// playbook, relative to the importing playbook's directory.
func (r *mqlAnsiblePlay) importedPlaybook() (*mqlAnsiblePlaybook, error) {
	ref := ""
	if r.play != nil {
		ref = r.play.ImportPlaybook
	}
	pb, err := resolveImportedPlaybook(r.MqlRuntime, []string{r.baseDir}, ref)
	if err != nil {
		return nil, err
	}
	if pb == nil {
		r.ImportedPlaybook.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return pb, nil
}

// roleApplications exposes how the play applies each role — the application
// directives (when, tags, vars) and the resolved role. Standalone playbook
// files resolve the role to null.
func (r *mqlAnsiblePlay) roleApplications() ([]any, error) {
	if r.play == nil {
		return []any{}, nil
	}
	apps := r.play.RoleApplications()
	out := make([]any, 0, len(apps))
	for i, app := range apps {
		id := r.MqlID() + "/roleApplication[" + strconv.Itoa(i) + "]"
		res, err := CreateResource(r.MqlRuntime, "ansible.play.roleApplication", map[string]*llx.RawData{
			"__id": llx.StringData(id),
			"name": llx.StringData(app.Name),
			"when": llx.StringData(app.When),
			"tags": llx.ArrayData(convert.SliceAnyToInterface(app.Tags), types.String),
			"vars": dictMapData(app.Vars),
		})
		if err != nil {
			return nil, err
		}
		mqlApp := res.(*mqlAnsiblePlayRoleApplication)
		mqlApp.roleName = app.Name
		out = append(out, mqlApp)
	}
	return out, nil
}

type mqlAnsiblePlayRoleApplicationInternal struct {
	roleName string
}

func (r *mqlAnsiblePlayRoleApplication) role() (*mqlAnsibleRole, error) {
	proj := ansibleProject(r.MqlRuntime)
	if proj == nil {
		r.Role.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	role := proj.RoleByName(r.roleName)
	if role == nil {
		r.Role.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newMqlAnsibleRole(r.MqlRuntime, role)
}

// dictSlice converts a slice of maps to a []any of normalized dicts for
// llx.ArrayData.
func dictSlice(items []map[string]any) []any {
	out := make([]any, len(items))
	for i, m := range items {
		out[i] = normalizeDict(m)
	}
	return out
}

func newMqlAnsibleHandler(runtime *plugin.Runtime, id string, handler *play.Handler) (*mqlAnsibleHandler, error) {
	res, err := CreateResource(runtime, "ansible.handler", map[string]*llx.RawData{
		"__id":   llx.StringData(id),
		"name":   llx.StringData(handler.Name),
		"action": dictData(handler.Action),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAnsibleHandler), nil
}

func newMqlAnsibleHandlers(runtime *plugin.Runtime, parentID string, handlers []*play.Handler) ([]any, error) {
	mqlHandlers := make([]any, 0, len(handlers))
	for i, h := range handlers {
		id := parentID + "/handlers[" + strconv.Itoa(i) + "]"
		mqlHandler, err := newMqlAnsibleHandler(runtime, id, h)
		if err != nil {
			return nil, err
		}
		mqlHandlers = append(mqlHandlers, mqlHandler)
	}
	return mqlHandlers, nil
}

func (r *mqlAnsiblePlay) handlers() ([]any, error) {
	if r.play == nil {
		return []any{}, nil
	}
	return newMqlAnsibleHandlers(r.MqlRuntime, r.MqlID(), r.play.Handlers)
}

func newMqlAnsibleTask(runtime *plugin.Runtime, id string, searchDirs []string, task *play.Task) (*mqlAnsibleTask, error) {
	res, err := CreateResource(runtime, "ansible.task", map[string]*llx.RawData{
		"__id":            llx.StringData(id),
		"name":            llx.StringData(task.Name),
		"line":            llx.IntData(int64(task.Line)),
		"action":          dictData(task.Action),
		"vars":            dictMapData(task.Vars),
		"tags":            llx.ArrayData(convert.SliceAnyToInterface(task.Tags), types.String),
		"register":        llx.StringData(task.Register),
		"become":          flagData(task.Become),
		"becomeDeclared":  llx.BoolData(task.Become.Set),
		"becomeUser":      llx.StringData(task.BecomeUser),
		"becomeMethod":    llx.StringData(task.BecomeMethod),
		"becomeFlags":     llx.StringData(task.BecomeFlags),
		"delegateTo":      llx.StringData(task.DelegateTo),
		"environment":     environmentData(task.Environment),
		"noLog":           dictData(task.NoLog),
		"ignoreErrors":    dictData(task.IgnoreErrors),
		"runOnce":         dictData(task.RunOnce),
		"when":            llx.StringData(string(task.When)),
		"failedWhen":      llx.StringData(string(task.FailedWhen)),
		"changedWhen":     llx.StringData(string(task.ChangedWhen)),
		"notify":          llx.ArrayData(convert.SliceAnyToInterface(task.Notify), types.String),
		"loop":            dictData(task.Loop),
		"loopControl":     dictData(task.LoopControl),
		"importPlaybook":  llx.StringData(task.ImportPlaybook),
		"includePlaybook": llx.StringData(task.IncludePlaybook),
		"importTasks":     llx.StringData(string(task.ImportTasks)),
		"includeTasks":    llx.StringData(string(task.IncludeTasks)),
	})
	if err != nil {
		return nil, err
	}
	mqlTask := res.(*mqlAnsibleTask)
	mqlTask.task = task
	mqlTask.searchDirs = searchDirs
	return mqlTask, nil
}

// newMqlAnsibleTasks creates the task resources of one task list. searchDirs
// are the directories a relative include/import path in these tasks is
// looked up in, most specific first.
func newMqlAnsibleTasks(runtime *plugin.Runtime, parentID, group string, searchDirs []string, tasks []*play.Task) ([]any, error) {
	mqlTasks := make([]any, 0, len(tasks))
	for i, t := range tasks {
		id := parentID + "/" + group + "[" + strconv.Itoa(i) + "]"
		mqlTask, err := newMqlAnsibleTask(runtime, id, searchDirs, t)
		if err != nil {
			return nil, err
		}
		mqlTasks = append(mqlTasks, mqlTask)
	}
	return mqlTasks, nil
}

type mqlAnsibleTaskInternal struct {
	task *play.Task
	// searchDirs are the directories a relative include/import path is
	// looked up in, in order: the including file's directory first, then the
	// role's tasks directory or the playbook's directory.
	searchDirs []string
}

func (r *mqlAnsibleTask) module() (string, error) {
	if r.task == nil {
		return "", nil
	}
	return r.task.Module(), nil
}

func (r *mqlAnsibleTask) moduleArgs() (any, error) {
	if r.task == nil {
		return nil, nil
	}
	return normalizeDict(r.task.ModuleArgs()), nil
}

func (r *mqlAnsiblePlay) preTasks() ([]any, error) {
	if r.play == nil {
		return []any{}, nil
	}
	return newMqlAnsibleTasks(r.MqlRuntime, r.MqlID(), "preTasks", []string{r.baseDir}, r.play.PreTasks)
}

func (r *mqlAnsiblePlay) tasks() ([]any, error) {
	if r.play == nil {
		return []any{}, nil
	}
	return newMqlAnsibleTasks(r.MqlRuntime, r.MqlID(), "tasks", []string{r.baseDir}, r.play.Tasks)
}

func (r *mqlAnsiblePlay) postTasks() ([]any, error) {
	if r.play == nil {
		return []any{}, nil
	}
	return newMqlAnsibleTasks(r.MqlRuntime, r.MqlID(), "postTasks", []string{r.baseDir}, r.play.PostTasks)
}

func (r *mqlAnsibleTask) block() ([]any, error) {
	if r.task == nil {
		return []any{}, nil
	}
	return newMqlAnsibleTasks(r.MqlRuntime, r.MqlID(), "block", r.searchDirs, r.task.Block)
}

func (r *mqlAnsibleTask) rescue() ([]any, error) {
	if r.task == nil {
		return []any{}, nil
	}
	return newMqlAnsibleTasks(r.MqlRuntime, r.MqlID(), "rescue", r.searchDirs, r.task.Rescue)
}

func (r *mqlAnsibleTask) always() ([]any, error) {
	if r.task == nil {
		return []any{}, nil
	}
	return newMqlAnsibleTasks(r.MqlRuntime, r.MqlID(), "always", r.searchDirs, r.task.Always)
}

// importedTasks resolves a literal import_tasks / include_tasks reference to the
// parsed tasks of the target file. A Jinja2-templated, missing or escaping path
// yields an empty list; the raw string fields remain authoritative. A target
// that exists but does not decode is a MalformedData error.
func (r *mqlAnsibleTask) importedTasks() ([]any, error) {
	if r.task == nil {
		return []any{}, nil
	}
	ref := firstNonEmpty(string(r.task.ImportTasks), string(r.task.IncludeTasks))
	path := resolveRefPath(r.searchDirs, ansibleAnalysisRoot(r.MqlRuntime), ref)
	if path == "" {
		return []any{}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	tasks, err := play.DecodeTaskList(data)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("cannot parse %s: %w", path, err))
	}
	// Ansible looks a nested include up relative to this file first, then
	// where the including task looked.
	dirs := append([]string{filepath.Dir(path)}, r.searchDirs...)
	return newMqlAnsibleTasks(r.MqlRuntime, r.MqlID(), "importedTasks", compactDirs(dirs), tasks)
}

// importedPlaybook resolves a literal import_playbook / include_playbook
// reference to the parsed playbook. A Jinja2-templated, missing or escaping
// path yields null; a target that does not decode is a MalformedData error.
func (r *mqlAnsibleTask) importedPlaybook() (*mqlAnsiblePlaybook, error) {
	ref := ""
	var dirs []string
	if r.task != nil {
		ref = firstNonEmpty(r.task.ImportPlaybook, r.task.IncludePlaybook)
		if len(r.searchDirs) > 0 {
			dirs = r.searchDirs[:1]
		}
	}
	pb, err := resolveImportedPlaybook(r.MqlRuntime, dirs, ref)
	if err != nil {
		return nil, err
	}
	if pb == nil {
		r.ImportedPlaybook.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return pb, nil
}

// resolveImportedPlaybook reads the playbook a literal import reference names.
// It returns nil, nil when there is nothing to follow: no reference, a
// template, or a path that is missing or leaves the analysis root.
func resolveImportedPlaybook(runtime *plugin.Runtime, searchDirs []string, ref string) (*mqlAnsiblePlaybook, error) {
	path := resolveRefPath(searchDirs, ansibleAnalysisRoot(runtime), ref)
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	playbook, err := play.DecodePlaybook(data)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("cannot parse %s: %w", path, err))
	}
	return newMqlAnsiblePlaybook(runtime, path, playbook)
}

// ansibleAnalysisRoot is the directory that include/import resolution is
// confined to: the project root in directory mode, or the connected playbook's
// directory in file mode.
func ansibleAnalysisRoot(runtime *plugin.Runtime) string {
	conn, ok := runtime.Connection.(*connection.AnsibleConnection)
	if !ok {
		return ""
	}
	return conn.BaseDir()
}

// resolveRefPath turns a literal include/import reference into the absolute
// path of an existing regular file, looking it up in each of searchDirs in
// order. It returns "" for a reference that is empty, a Jinja2 expression
// (which a static analyzer cannot follow) or an absolute path, and skips any
// candidate whose real path, with symlinks resolved, leaves root. That keeps a
// crafted playbook from reading arbitrary files on the host (for example
// `import_tasks: /etc/shadow` or a symlink pointing there).
func resolveRefPath(searchDirs []string, root, ref string) string {
	if ref == "" || root == "" || strings.Contains(ref, "{{") || filepath.IsAbs(ref) {
		return ""
	}
	for _, dir := range searchDirs {
		if dir == "" {
			continue
		}
		abs, err := filepath.Abs(filepath.Join(dir, ref))
		if err != nil {
			continue
		}
		fi, err := os.Stat(abs)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if project.WithinRoot(root, abs) {
			return abs
		}
	}
	return ""
}

// compactDirs drops repeated directories, keeping the first occurrence.
func compactDirs(dirs []string) []string {
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// dictData wraps a YAML-decoded value as a dict RawData after normalizing it.
func dictData(v any) *llx.RawData {
	return llx.DictData(normalizeDict(v))
}

// flagData returns a boolean playbook keyword. A value only known at run time
// (a Jinja2 template such as `become: "{{ needs_root }}"`) is null rather
// than a guess.
func flagData(f play.Flag) *llx.RawData {
	if !f.Known() {
		return &llx.RawData{Type: types.Bool}
	}
	return llx.BoolData(f.Value)
}

// environmentData returns the environment keyword. A templated environment
// (`environment: "{{ proxy_env }}"`) is null, since the variables it sets are
// only known at run time.
func environmentData(e play.Environment) *llx.RawData {
	if e.Expr != "" {
		return &llx.RawData{Type: types.Map(types.String, types.Dict)}
	}
	return dictMapData(e.Values)
}

// dictMapData wraps a YAML-decoded map as a map[string]dict RawData, normalizing
// each value.
func dictMapData(m map[string]any) *llx.RawData {
	if m == nil {
		return llx.MapData(map[string]any(nil), types.Dict)
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = normalizeDict(v)
	}
	return llx.MapData(out, types.Dict)
}

// normalizeDict converts a YAML-decoded value into the subset of types the llx
// dict representation accepts. yaml.v3 decodes integers as Go `int`, which the
// dict-to-primitive conversion rejects, so numeric types are widened to int64 /
// float64 and containers are normalized recursively.
func normalizeDict(v any) any {
	switch x := v.(type) {
	case int:
		return int64(x)
	case int8:
		return int64(x)
	case int16:
		return int64(x)
	case int32:
		return int64(x)
	case uint:
		if uint64(x) > math.MaxInt64 {
			return float64(x)
		}
		return int64(x)
	case uint8:
		return int64(x)
	case uint16:
		return int64(x)
	case uint32:
		return int64(x)
	case uint64:
		if x > math.MaxInt64 {
			return float64(x)
		}
		return int64(x)
	case float32:
		return float64(x)
	case time.Time:
		// yaml.v3 decodes an explicitly tagged !!timestamp into time.Time,
		// which the dict conversion rejects. A date without a time of day
		// keeps its date-only form.
		if x.Equal(time.Date(x.Year(), x.Month(), x.Day(), 0, 0, 0, 0, time.UTC)) {
			return x.Format(time.DateOnly)
		}
		return x.Format(time.RFC3339Nano)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = normalizeDict(x[i])
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeDict(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[fmt.Sprint(k)] = normalizeDict(val)
		}
		return out
	default:
		return v
	}
}
