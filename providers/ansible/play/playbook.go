// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package play

import (
	"maps"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Playbook is a collection of plays
type Playbook []*Play

// Play is a collection of tasks to be executed
// see https://docs.ansible.com/projects/ansible/latest/reference_appendices/playbooks_keywords.html
type Play struct {
	// Name is the name of the play
	Name string `yaml:"name,omitempty"`

	// Hosts is a pattern that matches hosts
	// see https://docs.ansible.com/projects/ansible/latest/inventory_guide/intro_patterns.html
	Hosts any `yaml:"hosts"`

	// RemoteUser sets the user to use for the connection
	// see https://docs.ansible.com/projects/ansible/latest/inventory_guide/connection_details.html
	RemoteUser string `yaml:"remote_user,omitempty"`

	// Become sets to true to activate privilege escalation.
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_privilege_escalation.html#become
	Become Flag `yaml:"become,omitempty"`

	// BecomeUser sets to user with desired privileges
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_privilege_escalation.html#become
	BecomeUser string `yaml:"become_user,omitempty"`

	// BecomeMethod overrides the default method of privilege escalation
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_privilege_escalation.html#become
	BecomeMethod string `yaml:"become_method,omitempty"`

	// BecomeFlags permits the use of specific flags
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_privilege_escalation.html#become
	BecomeFlags string `yaml:"become_flags,omitempty"`

	// Serial sets the batch size
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_strategies.html#setting-the-batch-size-with-serial
	Serial any `yaml:"serial,omitempty"` // Can be an integer or a string

	// Playbook execution strategy
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_strategies.html
	Strategy string `yaml:"strategy,omitempty"`

	// MaxFailPercentage sets a maximum failure percentage. Ansible types this
	// field as a percent, so beyond a plain integer it also accepts a float
	// (33.3) or a percent-suffixed string ("30%"). Decode it as any and
	// normalize with MaxFailPercentageValue so one of those forms can't fail
	// the whole playbook decode.
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_error_handling.html#maximum-failure-percentage
	MaxFailPercentage any `yaml:"max_fail_percentage,omitempty"`

	// IgnoreUnreachable sets to true to ignore unreachable hosts
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_error_handling.html#ignore-unreachable
	IgnoreUnreachable Flag `yaml:"ignore_unreachable,omitempty"`

	// AnyErrorsFatal finishes the fatal task on all hosts in the current batch
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_error_handling.html#aborting-on-the-first-error-any-errors-fatal
	AnyErrorsFatal Flag `yaml:"any_errors_fatal,omitempty"`

	// Vars are variables to be used in the play
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_variables.html
	Vars Mapping `yaml:"vars,omitempty"`

	// Tags scope which plays run with --tags / --skip-tags
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_tags.html
	Tags TagList `yaml:"tags,omitempty"`

	// Roles are a list of roles to be applied to the play. An entry is either a
	// bare role name or a mapping with a `role` key plus application directives
	// (when, tags, vars), so it is decoded as any and normalized by
	// RoleApplications.
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_reuse_roles.html
	Roles []any `yaml:"roles,omitempty"`

	// VarsFiles lists files of variables loaded into the play
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_variables.html#defining-variables-in-files
	VarsFiles StringList `yaml:"vars_files,omitempty"`

	// VarsPrompt defines variables prompted for interactively at runtime
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_prompts.html
	VarsPrompt []map[string]any `yaml:"vars_prompt,omitempty"`

	// Environment sets environment variables for all tasks in the play
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_environment.html
	Environment Environment `yaml:"environment,omitempty"`

	// Collections lists the collection search order for unqualified module names
	// see https://docs.ansible.com/projects/ansible/latest/collections_guide/collections_using_playbooks.html
	Collections StringList `yaml:"collections,omitempty"`

	// PreTasks run before roles
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_reuse_roles.html#using-roles
	PreTasks []*Task `yaml:"pre_tasks,omitempty"`

	// Tasks are a list of tasks to be executed
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_intro.html#id4
	Tasks []*Task `yaml:"tasks"`

	// PostTasks run after roles and tasks
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_reuse_roles.html#using-roles
	PostTasks []*Task `yaml:"post_tasks,omitempty"`

	// Handlers are tasks that only run when notified
	Handlers []*Handler `yaml:"handlers,omitempty"`

	GatherFacts string `yaml:"gather_facts,omitempty"`

	// ImportPlaybook is the playbook a play-level `import_playbook:` entry
	// pulls in, the usual shape of a site.yml.
	// see https://docs.ansible.com/projects/ansible/latest/collections/ansible/builtin/import_playbook_module.html
	ImportPlaybook string `yaml:"-"`

	// Line is the line of the file the play starts on.
	Line int `yaml:"-"`
}

// playAlias decodes a play without recursing into Play.UnmarshalYAML.
type playAlias Play

// UnmarshalYAML decodes a play and reads `import_playbook:` in its short, its
// ansible.builtin and its ansible.legacy spelling.
func (p *Play) UnmarshalYAML(node *yaml.Node) error {
	var a playAlias
	if err := node.Decode(&a); err != nil {
		return err
	}
	*p = Play(a)
	p.Line = node.Line
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if keywordName(node.Content[i].Value) != "import_playbook" || p.ImportPlaybook != "" {
			continue
		}
		var f TaskFile
		if err := f.UnmarshalYAML(node.Content[i+1]); err != nil {
			return err
		}
		p.ImportPlaybook = string(f)
	}
	return nil
}

// keywordName strips the ansible.builtin. or ansible.legacy. prefix from a
// key, so a fully qualified keyword such as ansible.builtin.include_tasks
// matches its short name.
func keywordName(key string) string {
	for _, prefix := range []string{"ansible.builtin.", "ansible.legacy."} {
		if rest, ok := strings.CutPrefix(key, prefix); ok {
			return rest
		}
	}
	return key
}

// MaxFailPercentageValue normalizes the play's max_fail_percentage into an
// integer percentage. Ansible types the field as a percent, so it may arrive
// from YAML as an int, a float (33.3), or a string with an optional trailing
// "%" ("30%"). The second result is false when the keyword is absent or not a
// number: Ansible then applies no limit, which differs from 0 (abort on the
// first failed host).
func (p *Play) MaxFailPercentageValue() (int64, bool) {
	switch v := p.MaxFailPercentage.(type) {
	case int:
		return int64(v), true
	case int64:
		return v, true
	case float64:
		return int64(v), true
	case string:
		s := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "%"))
		if s == "" {
			return 0, false
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return int64(f), true
		}
		return 0, false
	default:
		return 0, false
	}
}

// Tasks is a list of tasks to be executed
type Tasks struct {
	// Tasks are a list of tasks to be executed
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_intro.html#id4
	Tasks []*Task `yaml:"tasks"`
}

// Task is a single task to be executed
// see https://docs.ansible.com/projects/ansible/latest/reference_appendices/playbooks_keywords.html#task
type Task struct {
	// Name is the name of the task
	Name string `yaml:"name,omitempty"`

	// Action is the module to be executed
	Action map[string]any `yaml:",inline"` // Use inline to handle dynamic task modules

	// Vars are variables to be used in the play
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_variables.html
	Vars Mapping `yaml:"vars,omitempty"`

	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_tags.html
	Tags TagList `yaml:"tags,omitempty"`

	// Register is a variable to store the result of the task
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_variables.html#registering-variables
	Register string `yaml:"register,omitempty"`

	// Become sets to true to activate privilege escalation.
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_privilege_escalation.html#become
	Become Flag `yaml:"become,omitempty"`

	// BecomeUser sets to user with desired privileges
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_privilege_escalation.html#become
	BecomeUser string `yaml:"become_user,omitempty"`

	// BecomeMethod overrides the default method of privilege escalation
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_privilege_escalation.html#become
	BecomeMethod string `yaml:"become_method,omitempty"`

	// BecomeFlags permits the use of specific flags
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_privilege_escalation.html#become
	BecomeFlags string `yaml:"become_flags,omitempty"`

	// DelegateTo delegates the task to a specific host
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_delegation.html#delegating-tasks
	DelegateTo string `yaml:"delegate_to,omitempty"`

	// Environment sets environment variables for the task
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_environment.html
	Environment Environment `yaml:"environment,omitempty"`

	// NoLog hides sensitive task output from logs. Usually a boolean but
	// Ansible also accepts a Jinja2 templated string, so it is decoded as any.
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_advanced_syntax.html#keep-secret-data
	NoLog any `yaml:"no_log,omitempty"`

	// IgnoreErrors continues the play even if the task fails. Usually a boolean
	// but Ansible also accepts a Jinja2 templated string, so it is decoded as any.
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_error_handling.html#ignoring-failed-commands
	IgnoreErrors any `yaml:"ignore_errors,omitempty"`

	// RunOnce runs the task on only one host. Usually a boolean but Ansible
	// also accepts a Jinja2 templated string, so it is decoded as any.
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_delegation.html#run-once
	RunOnce any `yaml:"run_once,omitempty"`

	// Conditional statement to execute the task
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_conditionals.html#basic-conditionals-with-when
	When Condition `yaml:"when,omitempty"`

	// Failed condition
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_error_handling.html#defining-failure
	FailedWhen Condition `yaml:"failed_when,omitempty"`

	// Changed condition
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_error_handling.html#defining-changed
	ChangedWhen Condition `yaml:"changed_when,omitempty"`

	// Notify is a list of handlers to notify
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_handlers.html
	Notify StringList `yaml:"notify,omitempty"`

	// Loop is the items the task iterates over
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_loops.html
	Loop any `yaml:"loop,omitempty"`

	// LoopControl tunes loop behavior (loop_var, label, index_var, pause, etc.)
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_loops.html#limiting-loop-output-with-label
	LoopControl map[string]any `yaml:"loop_control,omitempty"`

	// Importing Playbooks
	// see https://docs.ansible.com/projects/ansible/2.9/user_guide/playbooks_reuse_includes.html
	ImportPlaybook string `yaml:"import_playbook,omitempty"`

	// Include Playbooks
	// see https://docs.ansible.com/projects/ansible/2.9/user_guide/playbooks_reuse_includes.html
	IncludePlaybook string `yaml:"include_playbook,omitempty"`

	// Import statements are pre-processed at the time playbooks are parsed
	// see https://docs.ansible.com/projects/ansible/2.9/user_guide/playbooks_reuse_includes.html
	ImportTasks TaskFile `yaml:"import_tasks,omitempty"`

	// Include statements are processed at the time the play is executed
	// see https://docs.ansible.com/projects/ansible/2.9/user_guide/playbooks_reuse_includes.html
	IncludeTasks TaskFile `yaml:"include_tasks,omitempty"`

	// Task grouping with blocks
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_blocks.html
	Block []*Task `yaml:"block,omitempty"`

	// Handle error in block
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_blocks.html
	Rescue []*Task `yaml:"rescue,omitempty"`

	// Always runs regardless of the results of the block
	// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_blocks.html
	Always []*Task `yaml:"always,omitempty"`

	// Line is the line of the file the task starts on.
	Line int `yaml:"-"`
}

// taskAlias decodes a task without recursing into Task.UnmarshalYAML.
type taskAlias Task

// UnmarshalYAML decodes a task. The inline action map catches every key that
// is not a struct field, which includes the fully qualified spellings of the
// include and import keywords (ansible.builtin.include_tasks,
// ansible.legacy.import_playbook, ...). Those are moved onto the same fields
// as their short names, so they are not mistaken for the task's module.
func (t *Task) UnmarshalYAML(node *yaml.Node) error {
	var a taskAlias
	if err := node.Decode(&a); err != nil {
		return err
	}
	*t = Task(a)
	t.Line = node.Line
	for key, v := range t.Action {
		name := keywordName(key)
		if name == key {
			continue
		}
		switch name {
		case "import_tasks":
			if t.ImportTasks == "" {
				t.ImportTasks = taskFileValue(v)
			}
		case "include_tasks":
			if t.IncludeTasks == "" {
				t.IncludeTasks = taskFileValue(v)
			}
		case "import_playbook":
			if t.ImportPlaybook == "" {
				t.ImportPlaybook = string(taskFileValue(v))
			}
		case "include_playbook":
			if t.IncludePlaybook == "" {
				t.IncludePlaybook = string(taskFileValue(v))
			}
		default:
			continue
		}
		delete(t.Action, key)
	}
	return nil
}

// Handler is a task that only runs when notified
// see https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_handlers.html
type Handler struct {
	// Name is the name of the handler
	Name string `yaml:"name,omitempty"`
	// Action is the module to be executed
	Action map[string]any `yaml:",inline"` // Use inline to handle dynamic handler modules
}

func DecodeTasks(data []byte) (Tasks, error) {
	var tasks Tasks
	err := yaml.Unmarshal(data, &tasks)
	if err != nil {
		return tasks, err
	}
	return tasks, nil
}

// compact returns xs without its nil elements, reusing the backing array when
// there is nothing to drop.
//
// A YAML sequence entry that is null — a bare `-`, `- ~`, or `- null` — decodes
// to a nil pointer. That happens for real whenever a play or task is commented
// out and its leading dash is left behind. Nothing downstream nil-checks these
// elements, so a single stray dash would otherwise panic the resource layer and
// take the whole scan with it (blocks run in executor goroutines, so the panic
// is not recoverable per-query).
func compact[T any](xs []*T) []*T {
	keep := xs[:0]
	for _, x := range xs {
		if x != nil {
			keep = append(keep, x)
		}
	}
	return keep
}

// compactTasks drops nil entries from a task list and from every nested
// block/rescue/always list, which are reached through the same accessors.
func compactTasks(tasks []*Task) []*Task {
	tasks = compact(tasks)
	for _, t := range tasks {
		t.Block = compactTasks(t.Block)
		t.Rescue = compactTasks(t.Rescue)
		t.Always = compactTasks(t.Always)
	}
	return tasks
}

func DecodePlaybook(data []byte) (Playbook, error) {
	var playbook Playbook
	err := yaml.Unmarshal(data, &playbook)
	if err != nil {
		return nil, err
	}

	playbook = compact(playbook)
	for _, p := range playbook {
		p.PreTasks = compactTasks(p.PreTasks)
		p.Tasks = compactTasks(p.Tasks)
		p.PostTasks = compactTasks(p.PostTasks)
		p.Handlers = compact(p.Handlers)
	}
	return playbook, nil
}

// DecodeTaskList decodes a bare YAML list of tasks, the shape used by a role's
// tasks/main.yml and by files referenced through import_tasks / include_tasks.
func DecodeTaskList(data []byte) ([]*Task, error) {
	var tasks []*Task
	if err := yaml.Unmarshal(data, &tasks); err != nil {
		return nil, err
	}
	return compactTasks(tasks), nil
}

// DecodeHandlerList decodes a bare YAML list of handlers, the shape used by a
// role's handlers/main.yml.
func DecodeHandlerList(data []byte) ([]*Handler, error) {
	var handlers []*Handler
	if err := yaml.Unmarshal(data, &handlers); err != nil {
		return nil, err
	}
	return compact(handlers), nil
}

// RoleApplication is a single role applied by a play, including the directives
// (when, tags, vars) supplied at the application site.
type RoleApplication struct {
	Name string
	When string
	Tags []string
	Vars map[string]any
}

// roleApplicationDirectives are the keys of a role mapping that are application
// keywords rather than role parameters: the attributes of Ansible's role
// definition (Base, Conditional, Taggable, CollectionSearch) and of
// Delegatable. Everything else becomes a role var.
var roleApplicationDirectives = map[string]bool{
	"role": true, "name": true, "when": true, "tags": true, "vars": true,
	"become": true, "become_user": true, "become_method": true, "become_flags": true,
	"become_exe": true, "delegate_to": true, "delegate_facts": true,
	"connection": true, "port": true, "remote_user": true, "module_defaults": true,
	"environment": true, "no_log": true, "run_once": true, "ignore_errors": true,
	"ignore_unreachable": true, "check_mode": true, "diff": true,
	"any_errors_fatal": true, "throttle": true, "timeout": true, "debugger": true,
	"collections": true,
}

// RoleApplications normalizes the play's roles into role applications. A bare
// string is the role name; a mapping carries the name (under `role` or `name`)
// plus its directives and parameters.
func (p *Play) RoleApplications() []RoleApplication {
	apps := make([]RoleApplication, 0, len(p.Roles))
	for _, entry := range p.Roles {
		switch v := entry.(type) {
		case string:
			apps = append(apps, RoleApplication{Name: v})
		case map[string]any:
			app := RoleApplication{
				Name: roleEntryName(v),
				When: stringifyCondition(v["when"]),
				Tags: anyToTags(v["tags"]),
				Vars: roleEntryVars(v),
			}
			apps = append(apps, app)
		}
	}
	return apps
}

// RoleNames returns just the role names a play applies, preserving order.
func (p *Play) RoleNames() []string {
	apps := p.RoleApplications()
	names := make([]string, 0, len(apps))
	for _, a := range apps {
		names = append(names, a.Name)
	}
	return names
}

func roleEntryName(m map[string]any) string {
	if r, ok := m["role"].(string); ok {
		return r
	}
	if n, ok := m["name"].(string); ok {
		return n
	}
	return ""
}

func roleEntryVars(m map[string]any) map[string]any {
	vars := map[string]any{}
	if explicit, ok := m["vars"].(map[string]any); ok {
		maps.Copy(vars, explicit)
	}
	for k, v := range m {
		if !roleApplicationDirectives[k] {
			vars[k] = v
		}
	}
	if len(vars) == 0 {
		return nil
	}
	return vars
}

// Module returns the module a task invokes — the action key as written in the
// source (for example `ansible.builtin.copy` or `command`), or "" when the task
// is a pure control-flow construct (block, include, etc.).
func (t *Task) Module() string {
	if module, _, ok := t.actionShorthand(); ok {
		return module
	}
	keys := make([]string, 0, len(t.Action))
	for k := range t.Action {
		if !isTaskKeyword(k) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys) // deterministic when more than one non-keyword key
	return keys[0]
}

// ModuleArgs returns the arguments passed to the task's module: the mapping
// under the module key, or for the `action:` and `local_action:` shorthands
// the free-form argument string or the mapping without its `module` key.
// Returns nil when there is no module.
func (t *Task) ModuleArgs() any {
	if _, args, ok := t.actionShorthand(); ok {
		return args
	}
	name := t.Module()
	if name == "" {
		return nil
	}
	return t.Action[name]
}

// actionShorthand reads the `action:` or `local_action:` keyword, which names
// the module either as the first word of a string (`local_action: shell echo
// hi`) or under the `module` key of a mapping (`action: {module: copy, src:
// a}`). The last result is false when the task uses neither.
func (t *Task) actionShorthand() (string, any, bool) {
	for _, key := range []string{"action", "local_action"} {
		switch v := t.Action[key].(type) {
		case string:
			s := strings.TrimSpace(v)
			fields := strings.Fields(s)
			if len(fields) == 0 {
				return "", nil, true
			}
			rest := strings.TrimSpace(strings.TrimPrefix(s, fields[0]))
			if rest == "" {
				return fields[0], nil, true
			}
			return fields[0], rest, true
		case map[string]any:
			module, _ := v["module"].(string)
			args := make(map[string]any, len(v))
			for k, val := range v {
				if k != "module" {
					args[k] = val
				}
			}
			if len(args) == 0 {
				return module, nil, true
			}
			return module, args, true
		}
	}
	return "", nil, false
}

// isTaskKeyword reports whether an inline action-map key is a task keyword
// rather than the module. Every with_<lookup> loop keyword counts.
func isTaskKeyword(key string) bool {
	return taskInlineDirectives[key] || strings.HasPrefix(key, "with_")
}

// taskInlineDirectives are the task keywords that can land in the inline
// action map because they have no struct field: the attributes of Ansible's
// Task, Base, Conditional, Taggable, CollectionSearch, Notifiable and
// Delegatable classes, minus the ones decoded into fields.
// see https://docs.ansible.com/projects/ansible/latest/reference_appendices/playbooks_keywords.html#task
var taskInlineDirectives = map[string]bool{
	"action": true, "args": true, "local_action": true,
	"until": true, "retries": true, "delay": true,
	"check_mode": true, "diff": true, "throttle": true, "timeout": true,
	"poll": true, "async": true,
	"remote_user": true, "connection": true, "port": true,
	"delegate_facts": true, "any_errors_fatal": true, "ignore_unreachable": true,
	"module_defaults": true, "collections": true, "debugger": true,
	"become_exe": true, "listen": true,
}

func stringifyCondition(v any) string {
	switch c := v.(type) {
	case string:
		return c
	case bool:
		return strconv.FormatBool(c)
	case []any:
		parts := make([]string, 0, len(c))
		for _, item := range c {
			switch x := item.(type) {
			case string:
				parts = append(parts, x)
			case bool:
				parts = append(parts, strconv.FormatBool(x))
			}
		}
		return joinConditions(parts)
	}
	return ""
}

// anyToTags normalizes a decoded `tags:` value the way Ansible does: a list
// keeps its entries, a scalar is split on commas.
func anyToTags(v any) []string {
	switch t := v.(type) {
	case string:
		return splitTags(t)
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := scalarString(item); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		if s, ok := scalarString(t); ok {
			return []string{s}
		}
	}
	return nil
}

func scalarString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case int:
		return strconv.Itoa(x), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(x), true
	}
	return "", false
}

// joinConditions combines a list of conditionals into one expression. Ansible
// evaluates each entry of a `when:` list on its own and requires all of them
// to hold, so they are joined with "and". Each entry is parenthesized when
// there is more than one, so an entry such as `a or b` keeps its meaning.
func joinConditions(parts []string) string {
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	}
	wrapped := make([]string, len(parts))
	for i, p := range parts {
		wrapped[i] = "(" + p + ")"
	}
	return strings.Join(wrapped, " and ")
}

// splitTags splits a scalar `tags:` value on commas, as Ansible does
// (`tags: web,db` is two tags), dropping empty entries.
func splitTags(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// The keyword decoders below never walk yaml.Node trees themselves. Anything
// that is not a plain scalar goes through node.Decode into a Go value, so
// yaml.v3's alias handling applies: its alias-expansion ratio limit stops a
// billion-laughs document, and the parser rejects self-referential anchors.
// The decoded value is then normalized; it is bounded by what yaml.v3 agreed
// to build, and maxValueDepth bounds the recursion over it.
const maxValueDepth = 32

// decodeValue decodes a node into a plain Go value through yaml.v3.
func decodeValue(node *yaml.Node) (any, error) {
	var v any
	if err := node.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// flattenScalars appends the scalars of a decoded value, flattening nested
// lists. Mappings are not lists of strings and are skipped.
func flattenScalars(out []string, v any, depth int) []string {
	if depth > maxValueDepth {
		return out
	}
	switch x := v.(type) {
	case []any:
		for _, item := range x {
			out = flattenScalars(out, item, depth+1)
		}
	default:
		if s, ok := scalarString(x); ok {
			out = append(out, s)
		}
	}
	return out
}

// StringList is a playbook keyword that takes a list of strings but that
// Ansible also accepts as a single scalar, for example `notify: restart nginx`
// or `vars_files: vars/main.yml`. Nested lists are flattened, which covers the
// first-found form of vars_files (`- [a.yml, b.yml]`).
type StringList []string

func (l *StringList) UnmarshalYAML(node *yaml.Node) error {
	*l = nil
	if node.Kind == yaml.ScalarNode {
		if node.Tag != "!!null" {
			*l = StringList{node.Value}
		}
		return nil
	}
	v, err := decodeValue(node)
	if err != nil {
		return err
	}
	*l = flattenScalars(nil, v, 0)
	return nil
}

// TagList is the `tags:` keyword. A list keeps its entries; a scalar is split
// on commas, as Ansible does, so `tags: web` and `tags: web,db` both decode.
type TagList []string

func (l *TagList) UnmarshalYAML(node *yaml.Node) error {
	*l = nil
	if node.Kind == yaml.ScalarNode {
		if node.Tag != "!!null" {
			*l = splitTags(node.Value)
		}
		return nil
	}
	v, err := decodeValue(node)
	if err != nil {
		return err
	}
	if s, ok := v.(string); ok {
		*l = splitTags(s)
		return nil
	}
	*l = flattenScalars(nil, v, 0)
	return nil
}

// Condition is a conditional keyword (when, failed_when, changed_when). Ansible
// accepts a single expression, a bare boolean, or a list of expressions that
// must all hold; a list is joined into one expression with "and".
type Condition string

func (c *Condition) UnmarshalYAML(node *yaml.Node) error {
	*c = ""
	if node.Kind == yaml.ScalarNode {
		if node.Tag != "!!null" {
			*c = Condition(node.Value)
		}
		return nil
	}
	v, err := decodeValue(node)
	if err != nil {
		return err
	}
	*c = Condition(joinConditions(flattenScalars(nil, v, 0)))
	return nil
}

// TaskFile is the target of import_tasks / include_tasks. Ansible accepts the
// file name as a scalar or, for include_tasks, as a mapping with a `file` key
// (`include_tasks: {file: setup.yml, apply: {tags: [setup]}}`).
type TaskFile string

func (f *TaskFile) UnmarshalYAML(node *yaml.Node) error {
	*f = ""
	if node.Kind == yaml.ScalarNode {
		if node.Tag != "!!null" {
			*f = TaskFile(node.Value)
		}
		return nil
	}
	v, err := decodeValue(node)
	if err != nil {
		return err
	}
	*f = taskFileValue(v)
	return nil
}

// taskFileValue reads an include/import target from a decoded value: the
// string itself, or the `file` (or `_raw_params`) key of a mapping.
func taskFileValue(v any) TaskFile {
	switch x := v.(type) {
	case string:
		return TaskFile(x)
	case map[string]any:
		if file, ok := x["file"].(string); ok && file != "" {
			return TaskFile(file)
		} else if raw, ok := x["_raw_params"].(string); ok {
			return TaskFile(raw)
		}
	}
	return ""
}

// Flag is a boolean playbook keyword (become, ignore_unreachable,
// any_errors_fatal). Ansible accepts YAML booleans, its own boolean spellings
// as strings or numbers ("yes", "on", 1), and Jinja2 templates
// (`become: "{{ needs_root }}"`). A template's value is only known at run
// time, so Expr keeps it and Value stays false.
type Flag struct {
	Value bool
	// Expr is the raw value when it cannot be resolved without running
	// Ansible: a template or a string Ansible does not read as a boolean.
	Expr string
	// Set reports whether the keyword is there with a value. Without one the
	// play or task inherits the setting.
	Set bool
}

// Known reports whether the flag's value was resolved statically.
func (f Flag) Known() bool { return f.Expr == "" }

func (f *Flag) UnmarshalYAML(node *yaml.Node) error {
	*f = Flag{}
	raw := node.Value
	if node.Kind != yaml.ScalarNode {
		v, err := decodeValue(node)
		if err != nil {
			return err
		}
		s, ok := scalarString(v)
		if !ok {
			if v == nil {
				return nil
			}
			// A list or mapping is not a value Ansible accepts for a boolean
			// keyword. Keep the play instead of failing the whole file.
			f.Expr = "<" + valueKindName(v) + ">"
			f.Set = true
			return nil
		}
		raw = s
	} else if node.Tag == "!!null" {
		return nil
	}
	f.Set = true
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "y", "yes", "on", "1", "1.0", "true", "t":
		f.Value = true
	case "n", "no", "off", "0", "0.0", "false", "f":
		f.Value = false
	default:
		f.Expr = raw
	}
	return nil
}

func valueKindName(v any) string {
	switch v.(type) {
	case []any:
		return "list"
	case map[string]any, map[any]any:
		return "mapping"
	}
	return "value"
}

// Mapping is a vars-style keyword. Ansible accepts a mapping or a list of
// mappings, which are merged in order with later entries winning.
type Mapping map[string]any

func (m *Mapping) UnmarshalYAML(node *yaml.Node) error {
	*m = nil
	v, err := decodeValue(node)
	if err != nil {
		return err
	}
	*m = toMapping(v)
	return nil
}

// toMapping normalizes a decoded vars-style value: a mapping is returned as is,
// a list of mappings is merged in order, anything else is nil.
func toMapping(v any) map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return x
	case []any:
		var out map[string]any
		for _, item := range x {
			sub, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if out == nil {
				out = map[string]any{}
			}
			maps.Copy(out, sub)
		}
		return out
	}
	return nil
}

// Environment is the `environment:` keyword: a mapping, a list of mappings, or
// a Jinja2 template naming a variable that holds the mapping
// (`environment: "{{ proxy_env }}"`). A template is kept in Expr because its
// contents are only known at run time.
type Environment struct {
	Values map[string]any
	Expr   string
}

func (e *Environment) UnmarshalYAML(node *yaml.Node) error {
	*e = Environment{}
	if node.Kind == yaml.ScalarNode {
		if node.Tag != "!!null" {
			e.Expr = node.Value
		}
		return nil
	}
	v, err := decodeValue(node)
	if err != nil {
		return err
	}
	if s, ok := v.(string); ok {
		e.Expr = s
		return nil
	}
	e.Values = toMapping(v)
	return nil
}
