// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ansible/connection"
	"gopkg.in/yaml.v3"
)

func newTestRuntime(t *testing.T, yaml string) *plugin.Runtime {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "playbook.yml")
	require.NoError(t, os.WriteFile(path, []byte(yaml), 0o600))
	asset := &inventory.Asset{Connections: []*inventory.Config{{
		Options: map[string]string{"path": path},
	}}}
	conn, err := connection.NewAnsibleConnection(1, asset, &inventory.Config{})
	require.NoError(t, err)
	return plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)
}

// Two plays with identical names used to collide on `__id = name`, causing the
// second play's MQL resource to silently reuse the first's state.
func TestPlayIDsUnique_SameName(t *testing.T) {
	rt := newTestRuntime(t, `---
- name: same
  hosts: a
  tasks:
    - name: do-thing
      ping:
- name: same
  hosts: b
  tasks:
    - name: do-thing
      ping:
`)
	a := &mqlAnsible{MqlRuntime: rt}
	plays, err := a.plays()
	require.NoError(t, err)
	require.Len(t, plays, 2)

	p0 := plays[0].(*mqlAnsiblePlay)
	p1 := plays[1].(*mqlAnsiblePlay)
	assert.NotEqual(t, p0.MqlID(), p1.MqlID(), "two plays with same name must have distinct __ids")
	assert.Equal(t, "play[0]", p0.MqlID())
	assert.Equal(t, "play[1]", p1.MqlID())

	// hosts must come from the correct play
	assert.Equal(t, "a", p0.Hosts.Data)
	assert.Equal(t, "b", p1.Hosts.Data)
}

// Two unnamed plays used to both get `__id = ""` and collide.
func TestPlayIDsUnique_Unnamed(t *testing.T) {
	rt := newTestRuntime(t, `---
- hosts: a
  tasks:
    - ping:
- hosts: b
  tasks:
    - ping:
`)
	a := &mqlAnsible{MqlRuntime: rt}
	plays, err := a.plays()
	require.NoError(t, err)
	require.Len(t, plays, 2)
	p0 := plays[0].(*mqlAnsiblePlay)
	p1 := plays[1].(*mqlAnsiblePlay)
	assert.NotEqual(t, p0.MqlID(), p1.MqlID())
	assert.Equal(t, "a", p0.Hosts.Data)
	assert.Equal(t, "b", p1.Hosts.Data)
}

// Same-named tasks across plays used to collide because the id prefix was
// global ("tasks") and a non-empty name replaced the prefix entirely.
func TestTaskIDsUnique_SameNameAcrossPlays(t *testing.T) {
	rt := newTestRuntime(t, `---
- name: play-a
  hosts: a
  tasks:
    - name: do-thing
      ping:
- name: play-b
  hosts: b
  tasks:
    - name: do-thing
      ping:
`)
	a := &mqlAnsible{MqlRuntime: rt}
	plays, err := a.plays()
	require.NoError(t, err)
	require.Len(t, plays, 2)

	tasks0, err := plays[0].(*mqlAnsiblePlay).tasks()
	require.NoError(t, err)
	tasks1, err := plays[1].(*mqlAnsiblePlay).tasks()
	require.NoError(t, err)
	require.Len(t, tasks0, 1)
	require.Len(t, tasks1, 1)

	t0 := tasks0[0].(*mqlAnsibleTask)
	t1 := tasks1[0].(*mqlAnsibleTask)
	assert.NotEqual(t, t0.MqlID(), t1.MqlID(), "same-named tasks in different plays must have distinct __ids")
	// task ids must be nested under the parent play id
	assert.Contains(t, t0.MqlID(), "play[0]")
	assert.Contains(t, t1.MqlID(), "play[1]")
	// and the internal task pointers must match their respective parents
	assert.NotSame(t, t0.task, t1.task)
}

// Task group prefixes (preTasks, tasks, postTasks) used to share id space across
// plays — also recursive groups (block/rescue/always) used to be flat.
func TestTaskIDsUnique_NestedGroups(t *testing.T) {
	rt := newTestRuntime(t, `---
- name: only
  hosts: a
  pre_tasks:
    - name: setup
      ping:
  tasks:
    - name: setup
      block:
        - name: setup
          ping:
        - name: setup
          ping:
      rescue:
        - name: setup
          ping:
      always:
        - name: setup
          ping:
  post_tasks:
    - name: setup
      ping:
  handlers:
    - name: setup
      ping:
`)
	a := &mqlAnsible{MqlRuntime: rt}
	plays, err := a.plays()
	require.NoError(t, err)
	require.Len(t, plays, 1)

	p := plays[0].(*mqlAnsiblePlay)
	pre, err := p.preTasks()
	require.NoError(t, err)
	tasks, err := p.tasks()
	require.NoError(t, err)
	post, err := p.postTasks()
	require.NoError(t, err)
	handlers, err := p.handlers()
	require.NoError(t, err)

	require.Len(t, pre, 1)
	require.Len(t, tasks, 1)
	require.Len(t, post, 1)
	require.Len(t, handlers, 1)

	tasksParent := tasks[0].(*mqlAnsibleTask)
	block, err := tasksParent.block()
	require.NoError(t, err)
	rescue, err := tasksParent.rescue()
	require.NoError(t, err)
	always, err := tasksParent.always()
	require.NoError(t, err)
	require.Len(t, block, 2)
	require.Len(t, rescue, 1)
	require.Len(t, always, 1)

	// Every id observed in this play must be globally unique even though every
	// task is named "setup".
	ids := map[string]string{}
	collect := func(label, id string) {
		t.Helper()
		if prev, ok := ids[id]; ok {
			t.Fatalf("id collision: %q used by %s and %s", id, prev, label)
		}
		ids[id] = label
	}
	collect("play", p.MqlID())
	collect("preTasks[0]", pre[0].(*mqlAnsibleTask).MqlID())
	collect("tasks[0]", tasksParent.MqlID())
	collect("postTasks[0]", post[0].(*mqlAnsibleTask).MqlID())
	collect("handlers[0]", handlers[0].(*mqlAnsibleHandler).MqlID())
	collect("block[0]", block[0].(*mqlAnsibleTask).MqlID())
	collect("block[1]", block[1].(*mqlAnsibleTask).MqlID())
	collect("rescue[0]", rescue[0].(*mqlAnsibleTask).MqlID())
	collect("always[0]", always[0].(*mqlAnsibleTask).MqlID())
}

// Calling a child accessor twice on the same play must return resources whose
// MqlIDs match — proving the cache works correctly with the new id scheme.
func TestTaskIDsStable_AcrossCalls(t *testing.T) {
	rt := newTestRuntime(t, `---
- name: p
  hosts: a
  tasks:
    - name: t
      ping:
`)
	a := &mqlAnsible{MqlRuntime: rt}
	plays, err := a.plays()
	require.NoError(t, err)
	require.Len(t, plays, 1)
	p := plays[0].(*mqlAnsiblePlay)

	first, err := p.tasks()
	require.NoError(t, err)
	second, err := p.tasks()
	require.NoError(t, err)
	require.Len(t, first, 1)
	require.Len(t, second, 1)
	assert.Same(t, first[0], second[0], "repeated tasks() calls must return the cached resource")
}

// Serial was parsed by the YAML decoder but never exposed. Make sure the field
// is now populated on the MQL resource.
func TestSerialIsExposed(t *testing.T) {
	rt := newTestRuntime(t, `---
- name: p
  hosts: a
  serial: 3
  tasks:
    - ping:
`)
	a := &mqlAnsible{MqlRuntime: rt}
	plays, err := a.plays()
	require.NoError(t, err)
	require.Len(t, plays, 1)
	assert.Equal(t, int64(3), plays[0].(*mqlAnsiblePlay).Serial.Data)
}

// Task-level security attributes (become family, no_log, ignore_errors,
// delegate_to, run_once, environment) must decode and be exposed on the MQL
// resource. The polymorphic dict fields must accept a Jinja2 templated string
// without breaking playbook parsing.
func TestTaskSecurityAttributesExposed(t *testing.T) {
	rt := newTestRuntime(t, `---
- name: p
  hosts: a
  tasks:
    - name: privileged
      command: /usr/bin/rotate-secrets
      become: true
      become_user: root
      become_method: sudo
      become_flags: "-H -S -n"
      delegate_to: localhost
      no_log: true
      run_once: true
      environment:
        HTTP_PROXY: http://proxy.example.com:8080
    - name: templated
      command: /usr/bin/maybe-fails
      ignore_errors: "{{ ansible_check_mode }}"
`)
	a := &mqlAnsible{MqlRuntime: rt}
	plays, err := a.plays()
	require.NoError(t, err)
	require.Len(t, plays, 1)

	tasks, err := plays[0].(*mqlAnsiblePlay).tasks()
	require.NoError(t, err)
	require.Len(t, tasks, 2)

	priv := tasks[0].(*mqlAnsibleTask)
	assert.Equal(t, true, priv.Become.Data)
	assert.Equal(t, "root", priv.BecomeUser.Data)
	assert.Equal(t, "sudo", priv.BecomeMethod.Data)
	assert.Equal(t, "-H -S -n", priv.BecomeFlags.Data)
	assert.Equal(t, "localhost", priv.DelegateTo.Data)
	assert.Equal(t, true, priv.NoLog.Data)
	assert.Equal(t, true, priv.RunOnce.Data)
	assert.Equal(t, "http://proxy.example.com:8080", priv.Environment.Data["HTTP_PROXY"])

	// A Jinja2 templated ignore_errors must be exposed as the raw string, not
	// fail to parse.
	templated := tasks[1].(*mqlAnsibleTask)
	assert.Equal(t, "{{ ansible_check_mode }}", templated.IgnoreErrors.Data)
}

// A templated become or environment is only known at run time, so the
// resource reports null instead of false or an empty map. Before, the template
// failed the decode and the playbook could not be scanned at all. Synthetic.
func TestTemplatedFlagsAreNull(t *testing.T) {
	rt := newTestRuntime(t, `---
- hosts: all
  become: "{{ needs_root }}"
  any_errors_fatal: yes
  environment: "{{ proxy_env }}"
  tasks:
    - name: templated
      command: /bin/true
      become: "{{ needs_root }}"
      notify: restart nginx
      when:
        - a or b
        - c
    - name: plain
      command: /bin/true
      become: on
`)
	a := &mqlAnsible{MqlRuntime: rt}
	plays, err := a.plays()
	require.NoError(t, err)
	require.Len(t, plays, 1)
	p := plays[0].(*mqlAnsiblePlay)
	assert.True(t, p.Become.IsNull())
	assert.Equal(t, true, p.AnyErrorsFatal.Data)
	assert.True(t, p.Environment.IsNull())

	tasks, err := p.tasks()
	require.NoError(t, err)
	require.Len(t, tasks, 2)
	templated := tasks[0].(*mqlAnsibleTask)
	assert.True(t, templated.Become.IsNull())
	assert.Equal(t, []any{"restart nginx"}, templated.Notify.Data)
	assert.Equal(t, "(a or b) and (c)", templated.When.Data)

	plain := tasks[1].(*mqlAnsibleTask)
	assert.False(t, plain.Become.IsNull())
	assert.Equal(t, true, plain.Become.Data)
}

// Synthetic: unquoted dates in vars; no target showed this. yaml.v3 decodes
// them into time.Time, which used to fail the dict conversion of the whole map.
func TestDictMapDataTimestamps(t *testing.T) {
	var vars map[string]any
	require.NoError(t, yaml.Unmarshal([]byte("release: 2024-01-15\nat: 2024-01-15T10:00:00.5Z\nname: x\n"), &vars))

	raw := dictMapData(vars)
	res := raw.Result()
	assert.Empty(t, res.Error)
	assert.Equal(t, map[string]any{"release": "2024-01-15", "at": "2024-01-15T10:00:00.5Z", "name": "x"}, raw.Value)
}

// Synthetic: no target showed this. An absent max_fail_percentage is null
// (no limit), unlike an explicit 0 (abort on the first failed host).
func TestMaxFailPercentageNullWhenAbsent(t *testing.T) {
	rt := newTestRuntime(t, "- hosts: a\n- hosts: b\n  max_fail_percentage: 0\n")
	plays, err := (&mqlAnsible{MqlRuntime: rt}).plays()
	require.NoError(t, err)
	require.Len(t, plays, 2)
	assert.True(t, plays[0].(*mqlAnsiblePlay).MaxFailPercentage.IsNull())
	p1 := plays[1].(*mqlAnsiblePlay)
	assert.False(t, p1.MaxFailPercentage.IsNull())
	assert.Equal(t, int64(0), p1.MaxFailPercentage.Data)
}

// Synthetic: no target showed this. A reference is looked up in each search
// directory in order, and never resolves outside the root: not by an absolute
// path, not by `..`, not by a symlink, not through a template.
func TestResolveRefPath(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	write := func(rel string) {
		p := filepath.Join(root, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte("- ping:\n"), 0o600))
	}
	write("tasks/setup.yml")
	write("roles/web/tasks/common.yml")
	write("roles/web/tasks/sub/common.yml")
	write("roles/web/handlers/main.yml")
	require.NoError(t, os.WriteFile(filepath.Join(outside, "secret.yml"), []byte("x: 1\n"), 0o600))
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret.yml"), filepath.Join(root, "tasks", "link.yml")))

	sub := filepath.Join(root, "roles/web/tasks/sub")
	roleTasks := filepath.Join(root, "roles/web/tasks")
	cases := []struct {
		dirs []string
		ref  string
		want string
	}{
		{[]string{root}, "tasks/setup.yml", filepath.Join(root, "tasks/setup.yml")},
		{[]string{roleTasks}, "../handlers/main.yml", filepath.Join(root, "roles/web/handlers/main.yml")},
		// The including file's directory wins over the role's tasks dir.
		{[]string{sub, roleTasks}, "common.yml", filepath.Join(sub, "common.yml")},
		// A file only in the role's tasks dir is found from a nested include.
		{[]string{sub, roleTasks}, "../../../../tasks/setup.yml", filepath.Join(root, "tasks/setup.yml")},
		{[]string{filepath.Join(sub, "x"), roleTasks}, "common.yml", filepath.Join(roleTasks, "common.yml")},
		{[]string{root}, "missing.yml", ""},
		{[]string{root}, "/etc/passwd", ""},
		{[]string{root}, "../outside.yml", ""},
		{[]string{root}, "tasks/link.yml", ""},
		{[]string{root}, "{{ role_path }}/tasks.yml", ""},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, resolveRefPath(c.dirs, root, c.ref), "dirs=%q ref=%q", c.dirs, c.ref)
	}
}

// Synthetic: the site.yml layout from the playbook reuse docs; no target
// showed this. A play-level import_playbook resolves to the imported playbook,
// a missing target is null, and a target that does not decode is an error.
func TestPlayImportedPlaybook(t *testing.T) {
	rt := newProjectRuntimeAt(t, writeProject(t, map[string]string{
		"site.yml":         "- import_playbook: web.yml\n- ansible.builtin.import_playbook: playbooks/db.yml\n- import_playbook: missing.yml\n- import_playbook: bad.txt\n- hosts: all\n",
		"web.yml":          "- hosts: web\n  tasks:\n    - ping:\n",
		"playbooks/db.yml": "- hosts: db\n",
		"bad.txt":          "- hosts: a\n  hosts: b\n",
	}))
	proj := &mqlAnsibleProject{MqlRuntime: rt}
	playbooks, err := proj.playbooks()
	require.NoError(t, err)
	var site *mqlAnsiblePlaybook
	for _, pb := range playbooks {
		if filepath.Base(pb.(*mqlAnsiblePlaybook).Path.Data) == "site.yml" {
			site = pb.(*mqlAnsiblePlaybook)
		}
	}
	require.NotNil(t, site)
	plays, err := site.plays()
	require.NoError(t, err)
	require.Len(t, plays, 5)

	web := plays[0].(*mqlAnsiblePlay)
	assert.Equal(t, "web.yml", web.ImportPlaybook.Data)
	pb, err := web.importedPlaybook()
	require.NoError(t, err)
	require.NotNil(t, pb)
	webPlays, err := pb.plays()
	require.NoError(t, err)
	require.Len(t, webPlays, 1)
	assert.Equal(t, "web", webPlays[0].(*mqlAnsiblePlay).Hosts.Data)

	db := plays[1].(*mqlAnsiblePlay)
	assert.Equal(t, "playbooks/db.yml", db.ImportPlaybook.Data)
	pb, err = db.importedPlaybook()
	require.NoError(t, err)
	require.NotNil(t, pb)

	missing := plays[2].(*mqlAnsiblePlay)
	pb, err = missing.importedPlaybook()
	require.NoError(t, err)
	assert.Nil(t, pb)
	assert.True(t, missing.ImportedPlaybook.IsNull())

	_, err = plays[3].(*mqlAnsiblePlay).importedPlaybook()
	assert.True(t, errors.Is(err, llx.ErrMalformedData), "bad.txt: %v", err)

	regular := plays[4].(*mqlAnsiblePlay)
	assert.Equal(t, "", regular.ImportPlaybook.Data)
	pb, err = regular.importedPlaybook()
	require.NoError(t, err)
	assert.Nil(t, pb)
}

// Synthetic: a role whose tasks include a file from a subdirectory that in
// turn includes a sibling of main.yml; no target showed this. Ansible finds
// that file in the role's tasks directory. A target that does not decode is
// an error, a missing one an empty list.
func TestImportedTasksSearchPathAndMalformed(t *testing.T) {
	rt := newProjectRuntimeAt(t, writeProject(t, map[string]string{
		"roles/web/tasks/main.yml":   "- include_tasks: sub/a.yml\n- import_tasks: broken.yml\n- include_tasks: nowhere.yml\n",
		"roles/web/tasks/sub/a.yml":  "- ansible.builtin.include_tasks: common.yml\n",
		"roles/web/tasks/common.yml": "- name: shared\n  ping:\n",
		"roles/web/tasks/broken.yml": "- name: a\n  name: b\n",
	}))
	proj := &mqlAnsibleProject{MqlRuntime: rt}
	roles, err := proj.roles()
	require.NoError(t, err)
	tasks, err := findRole(t, roles, "web").tasks()
	require.NoError(t, err)
	require.Len(t, tasks, 3)

	level1, err := tasks[0].(*mqlAnsibleTask).importedTasks()
	require.NoError(t, err)
	require.Len(t, level1, 1)
	level2, err := level1[0].(*mqlAnsibleTask).importedTasks()
	require.NoError(t, err)
	require.Len(t, level2, 1)
	assert.Equal(t, "shared", level2[0].(*mqlAnsibleTask).Name.Data)

	_, err = tasks[1].(*mqlAnsibleTask).importedTasks()
	assert.True(t, errors.Is(err, llx.ErrMalformedData), "broken.yml: %v", err)

	missing, err := tasks[2].(*mqlAnsibleTask).importedTasks()
	require.NoError(t, err)
	assert.Empty(t, missing)
}

// Synthetic: lines counted in the text below, with comments, a blank line and
// a nested block between the entries.
func TestLinesAndDeclaredBecome(t *testing.T) {
	rt := newTestRuntime(t, `---
# web tier
- name: inherits
  hosts: web
  tasks:

    # sets it off
    - name: off
      command: /bin/true
      become: false
    - block:
        - name: nested
          command: /bin/true
- hosts: db
  become: "{{ needs_root }}"
`)
	plays, err := (&mqlAnsible{MqlRuntime: rt}).plays()
	require.NoError(t, err)
	require.Len(t, plays, 2)

	web := plays[0].(*mqlAnsiblePlay)
	assert.Equal(t, int64(3), web.Line.Data)
	assert.False(t, web.BecomeDeclared.Data)
	assert.False(t, web.Become.Data)

	db := plays[1].(*mqlAnsiblePlay)
	assert.Equal(t, int64(14), db.Line.Data)
	assert.True(t, db.BecomeDeclared.Data, "a template sets it, to a value only known at run time")
	assert.True(t, db.Become.IsNull())

	tasks, err := web.tasks()
	require.NoError(t, err)
	require.Len(t, tasks, 2)
	off := tasks[0].(*mqlAnsibleTask)
	assert.Equal(t, int64(8), off.Line.Data)
	assert.True(t, off.BecomeDeclared.Data)
	assert.False(t, off.Become.Data)

	block := tasks[1].(*mqlAnsibleTask)
	assert.Equal(t, int64(11), block.Line.Data)
	nested, err := block.block()
	require.NoError(t, err)
	require.Len(t, nested, 1)
	assert.Equal(t, int64(12), nested[0].(*mqlAnsibleTask).Line.Data)
	assert.False(t, nested[0].(*mqlAnsibleTask).BecomeDeclared.Data)
}
