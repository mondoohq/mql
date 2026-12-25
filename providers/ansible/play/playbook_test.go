// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package play

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlaybookDecoding(t *testing.T) {
	t.Run("load default playbook", func(t *testing.T) {
		data, err := os.ReadFile("./testdata/play_default.yml")
		require.NoError(t, err)

		playbook, err := DecodePlaybook(data)
		require.NoError(t, err)
		require.NotNil(t, playbook)

		play := playbook[0]
		assert.Equal(t, "webservers", play.Hosts)
		assert.Equal(t, "root", play.RemoteUser)
		assert.Equal(t, 80, play.Vars["http_port"])

		assert.Equal(t, 3, len(play.Tasks))
		assert.Equal(t, "ensure apache is at the latest version", play.Tasks[0].Name)

		action := play.Tasks[0].Action["yum"].(map[string]any)
		assert.Equal(t, "httpd", action["name"])

		assert.Equal(t, 1, len(play.Handlers))
		assert.Equal(t, "restart apache", play.Handlers[0].Name)

		handler := play.Handlers[0].Action["service"].(map[string]any)
		assert.Equal(t, "httpd", handler["name"])
	})

	t.Run("load playbook with roles", func(t *testing.T) {
		data, err := os.ReadFile("./testdata/play_role.yml")
		require.NoError(t, err)

		playbook, err := DecodePlaybook(data)
		require.NoError(t, err)
		require.NotNil(t, playbook)

		play := playbook[0]
		assert.Equal(t, "webservers", play.Hosts)
		assert.Equal(t, []string{"common", "webservers"}, play.RoleNames())
	})

	t.Run("load playbook with parameterized roles", func(t *testing.T) {
		playbook, err := DecodePlaybook([]byte(`---
- hosts: web
  roles:
    - common
    - role: nginx
      when: ansible_os_family == "Debian"
      tags: [web, frontend]
      http_port: 8080
`))
		require.NoError(t, err)

		apps := playbook[0].RoleApplications()
		require.Len(t, apps, 2)
		assert.Equal(t, "common", apps[0].Name)
		assert.Equal(t, "nginx", apps[1].Name)
		assert.Equal(t, `ansible_os_family == "Debian"`, apps[1].When)
		assert.Equal(t, []string{"web", "frontend"}, apps[1].Tags)
		assert.Equal(t, 8080, apps[1].Vars["http_port"])
	})

	t.Run("load playbook with vars", func(t *testing.T) {
		data, err := os.ReadFile("./testdata/play_vars.yml")
		require.NoError(t, err)

		playbook, err := DecodePlaybook(data)
		require.NoError(t, err)
		require.NotNil(t, playbook)

		play := playbook[0]
		list := play.Vars["list1"]
		assert.Equal(t, []any{"apple", "banana", "fig"}, list)
	})

	t.Run("load playbook with serial", func(t *testing.T) {
		data, err := os.ReadFile("./testdata/play_serial.yml")
		require.NoError(t, err)

		playbook, err := DecodePlaybook(data)
		require.NoError(t, err)
		require.NotNil(t, playbook)

		play := playbook[0]
		assert.Equal(t, 3, play.Serial)
		assert.Equal(t, "False", play.GatherFacts)
	})

	t.Run("load playbook with multiple plays", func(t *testing.T) {
		data, err := os.ReadFile("./testdata/play_multi.yml")
		require.NoError(t, err)

		playbook, err := DecodePlaybook(data)
		require.NoError(t, err)
		require.NotNil(t, playbook)

		assert.Equal(t, 2, len(playbook))
	})

	t.Run("load playbook with blocks and errors", func(t *testing.T) {
		data, err := os.ReadFile("./testdata/play_blocks_errors.yml")
		require.NoError(t, err)

		playbook, err := DecodePlaybook(data)
		require.NoError(t, err)
		require.NotNil(t, playbook)

		play := playbook[0]
		assert.Equal(t, "Accumulate failure", play.Tasks[0].Rescue[0].Name)
		assert.Equal(t, 1, len(play.Tasks[0].Rescue))
		// `always` on the outer block contains a single nested block task
		require.Equal(t, 1, len(play.Tasks[0].Always))
		assert.Equal(t, "Tasks that will always run after the main block", play.Tasks[0].Always[0].Name)
		assert.Equal(t, 4, len(play.Tasks[0].Always[0].Block))
	})

	t.Run("load playbook with tags, pre/post_tasks, loop, and always", func(t *testing.T) {
		data, err := os.ReadFile("./testdata/play_tags_loop.yml")
		require.NoError(t, err)

		playbook, err := DecodePlaybook(data)
		require.NoError(t, err)
		require.NotNil(t, playbook)

		p := playbook[0]
		assert.Equal(t, TagList{"web", "provisioning"}, p.Tags)

		require.Equal(t, 1, len(p.PreTasks))
		assert.Equal(t, "Wait for the host to come online", p.PreTasks[0].Name)
		assert.Equal(t, TagList{"bootstrap"}, p.PreTasks[0].Tags)

		require.Equal(t, 1, len(p.PostTasks))
		assert.Equal(t, "Notify monitoring system", p.PostTasks[0].Name)
		assert.Equal(t, TagList{"notify"}, p.PostTasks[0].Tags)

		require.GreaterOrEqual(t, len(p.Tasks), 2)

		installTask := p.Tasks[0]
		assert.Equal(t, "Install packages", installTask.Name)
		assert.Equal(t, TagList{"packages"}, installTask.Tags)
		assert.Equal(t, []any{"httpd", "memcached"}, installTask.Loop)
		assert.Equal(t, "pkg", installTask.LoopControl["loop_var"])
		assert.Equal(t, "{{ pkg }}", installTask.LoopControl["label"])

		blockTask := p.Tasks[1]
		require.Equal(t, 1, len(blockTask.Block))
		require.Equal(t, 1, len(blockTask.Rescue))
		require.Equal(t, 1, len(blockTask.Always))
		assert.Equal(t, "Reload firewalld", blockTask.Always[0].Name)
	})

	t.Run("load playbook with task-level security attributes", func(t *testing.T) {
		data, err := os.ReadFile("./testdata/play_security.yml")
		require.NoError(t, err)

		playbook, err := DecodePlaybook(data)
		require.NoError(t, err)
		require.NotNil(t, playbook)

		p := playbook[0]
		require.Equal(t, 2, len(p.Tasks))

		privileged := p.Tasks[0]
		assert.Equal(t, Flag{Value: true, Set: true}, privileged.Become)
		assert.Equal(t, "root", privileged.BecomeUser)
		assert.Equal(t, "sudo", privileged.BecomeMethod)
		assert.Equal(t, "-H -S -n", privileged.BecomeFlags)
		assert.Equal(t, "localhost", privileged.DelegateTo)
		assert.Equal(t, true, privileged.NoLog)
		assert.Equal(t, true, privileged.RunOnce)
		assert.Equal(t, "http://proxy.example.com:8080", privileged.Environment.Values["HTTP_PROXY"])

		// A templated string for ignore_errors must not break parsing.
		templated := p.Tasks[1]
		assert.Equal(t, "{{ ansible_check_mode }}", templated.IgnoreErrors)
	})
}

func TestTaskDecoding(t *testing.T) {
	t.Run("load task with blocks", func(t *testing.T) {
		data, err := os.ReadFile("./testdata/tasks_blocks.yml")
		require.NoError(t, err)

		tasks, err := DecodeTasks(data)
		require.NoError(t, err)
		require.NotNil(t, tasks)

		task := tasks.Tasks[0]
		assert.Equal(t, "install httpd and memcached", task.Block[0].Name)
		assert.Equal(t, 3, len(task.Block))
	})

	t.Run("load task with vars", func(t *testing.T) {
		data, err := os.ReadFile("./testdata/tasks_vars.yml")
		require.NoError(t, err)

		tasks, err := DecodeTasks(data)
		require.NoError(t, err)
		require.NotNil(t, tasks)

		task := tasks.Tasks[0]
		assert.Equal(t, "copy a file from a fileshare with custom credentials", task.Name)
		assert.Equal(t, 1, len(task.Action))
		assert.Equal(t, 5, len(task.Vars))
	})
}

// Synthetic: max_fail_percentage shapes from the playbook keyword docs; no
// target showed these. Absent or unparseable means Ansible applies no limit,
// which is not the same as 0 (abort on the first failure).
func TestMaxFailPercentageValue(t *testing.T) {
	tests := []struct {
		name   string
		raw    any
		want   int64
		wantOK bool
	}{
		{"absent", nil, 0, false},
		{"zero", 0, 0, true},
		{"plain int", 30, 30, true},
		{"int64", int64(45), 45, true},
		{"float", 33.3, 33, true},
		{"percent string", "30%", 30, true},
		{"percent string with spaces", " 50 % ", 50, true},
		{"bare numeric string", "20", 20, true},
		{"empty string", "", 0, false},
		{"garbage string", "abc", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &Play{MaxFailPercentage: tt.raw}
			got, ok := p.MaxFailPercentageValue()
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

// A percent-suffixed max_fail_percentage is valid Ansible (the field is typed
// as a percent). It must not fail the whole playbook decode the way it would
// when the struct field was a plain int.
func TestMaxFailPercentagePercentStringDecodes(t *testing.T) {
	data := []byte("- name: percent play\n  hosts: all\n  max_fail_percentage: 30%\n")
	pb, err := DecodePlaybook(data)
	require.NoError(t, err)
	require.Len(t, pb, 1)
	got, ok := pb[0].MaxFailPercentageValue()
	assert.True(t, ok)
	assert.Equal(t, int64(30), got)
}

// Each case is a keyword shape that Ansible accepts and that a strict Go type
// rejected, failing the whole file. Synthetic: written from the playbook
// keyword documentation; the shapes are common in published roles.
func TestTolerantKeywordShapes(t *testing.T) {
	t.Run("notify as a scalar", func(t *testing.T) {
		tasks, err := DecodeTaskList([]byte("- name: conf\n  template: {src: a, dest: b}\n  notify: restart nginx\n"))
		require.NoError(t, err)
		assert.Equal(t, StringList{"restart nginx"}, tasks[0].Notify)
	})

	t.Run("notify as a list", func(t *testing.T) {
		tasks, err := DecodeTaskList([]byte("- command: x\n  notify: [a, b]\n"))
		require.NoError(t, err)
		assert.Equal(t, StringList{"a", "b"}, tasks[0].Notify)
	})

	t.Run("tags as a scalar and comma separated", func(t *testing.T) {
		tasks, err := DecodeTaskList([]byte("- command: x\n  tags: web\n- command: y\n  tags: web, db\n- command: z\n  tags: [1, two]\n"))
		require.NoError(t, err)
		assert.Equal(t, TagList{"web"}, tasks[0].Tags)
		assert.Equal(t, TagList{"web", "db"}, tasks[1].Tags)
		assert.Equal(t, TagList{"1", "two"}, tasks[2].Tags)
	})

	t.Run("when as a list is the conjunction of its entries", func(t *testing.T) {
		tasks, err := DecodeTaskList([]byte("- command: x\n  when:\n    - a or b\n    - c is defined\n"))
		require.NoError(t, err)
		assert.Equal(t, Condition("(a or b) and (c is defined)"), tasks[0].When)
	})

	t.Run("when as a one-entry list and as a bare boolean", func(t *testing.T) {
		tasks, err := DecodeTaskList([]byte("- command: x\n  when: [ready]\n  changed_when: false\n  failed_when:\n    - rc != 0\n    - \"'ok' not in out\"\n"))
		require.NoError(t, err)
		assert.Equal(t, Condition("ready"), tasks[0].When)
		assert.Equal(t, Condition("false"), tasks[0].ChangedWhen)
		assert.Equal(t, Condition("(rc != 0) and ('ok' not in out)"), tasks[0].FailedWhen)
	})

	t.Run("become in its boolean spellings", func(t *testing.T) {
		tasks, err := DecodeTaskList([]byte(`
- command: a
  become: yes
- command: b
  become: "no"
- command: c
  become: 1
- command: d
  become: "{{ needs_root }}"
- command: e
- command: f
  become:
`))
		require.NoError(t, err)
		assert.Equal(t, Flag{Value: true, Set: true}, tasks[0].Become)
		assert.Equal(t, Flag{Value: false, Set: true}, tasks[1].Become)
		assert.Equal(t, Flag{Value: true, Set: true}, tasks[2].Become)
		assert.Equal(t, Flag{Expr: "{{ needs_root }}", Set: true}, tasks[3].Become)
		assert.False(t, tasks[3].Become.Known())
		assert.Equal(t, Flag{}, tasks[4].Become)
		assert.True(t, tasks[4].Become.Known())
		assert.Equal(t, Flag{}, tasks[5].Become, "a keyword without a value sets nothing")
	})

	t.Run("include_tasks with a file mapping", func(t *testing.T) {
		tasks, err := DecodeTaskList([]byte("- include_tasks:\n    file: setup.yml\n    apply: {tags: [setup]}\n- import_tasks: other.yml\n"))
		require.NoError(t, err)
		assert.Equal(t, TaskFile("setup.yml"), tasks[0].IncludeTasks)
		assert.Equal(t, TaskFile("other.yml"), tasks[1].ImportTasks)
	})

	t.Run("templated environment and a list of environment mappings", func(t *testing.T) {
		tasks, err := DecodeTaskList([]byte(`
- command: a
  environment: "{{ proxy_env }}"
- command: b
  environment:
    - HTTP_PROXY: http://one
    - HTTPS_PROXY: http://two
      HTTP_PROXY: http://three
`))
		require.NoError(t, err)
		assert.Equal(t, "{{ proxy_env }}", tasks[0].Environment.Expr)
		assert.Nil(t, tasks[0].Environment.Values)
		assert.Equal(t, "", tasks[1].Environment.Expr)
		assert.Equal(t, map[string]any{"HTTP_PROXY": "http://three", "HTTPS_PROXY": "http://two"}, tasks[1].Environment.Values)
	})
}

// A play written with every tolerant shape at once must decode with all its
// plays and tasks, instead of the whole file being dropped. Synthetic.
func TestDecodePlaybookMixedShapes(t *testing.T) {
	pb, err := DecodePlaybook([]byte(`
- hosts: [web, db]
  become: "{{ use_sudo }}"
  any_errors_fatal: yes
  ignore_unreachable: "true"
  tags: deploy
  vars_files: vars/main.yml
  collections: community.general
  vars:
    - a: 1
    - b: 2
  environment: "{{ proxy_env }}"
  roles:
    - common
    - role: nginx
      tags: web,frontend
      when:
        - nginx_enabled
        - ansible_os_family == "Debian"
  tasks:
    - name: render config
      template: {src: nginx.conf.j2, dest: /etc/nginx/nginx.conf}
      notify: restart nginx
      when:
        - a or b
        - c
- hosts: all
  vars_files:
    - ["vars/{{ os }}.yml", vars/default.yml]
    - vars/common.yml
  tasks:
    - include_tasks: {file: extra.yml}
`))
	require.NoError(t, err)
	require.Len(t, pb, 2)

	p := pb[0]
	assert.Equal(t, []any{"web", "db"}, p.Hosts)
	assert.Equal(t, Flag{Expr: "{{ use_sudo }}", Set: true}, p.Become)
	assert.Equal(t, Flag{Value: true, Set: true}, p.AnyErrorsFatal)
	assert.Equal(t, Flag{Value: true, Set: true}, p.IgnoreUnreachable)
	assert.Equal(t, TagList{"deploy"}, p.Tags)
	assert.Equal(t, StringList{"vars/main.yml"}, p.VarsFiles)
	assert.Equal(t, StringList{"community.general"}, p.Collections)
	assert.Equal(t, Mapping{"a": 1, "b": 2}, p.Vars)
	assert.Equal(t, "{{ proxy_env }}", p.Environment.Expr)

	apps := p.RoleApplications()
	require.Len(t, apps, 2)
	assert.Equal(t, []string{"web", "frontend"}, apps[1].Tags)
	assert.Equal(t, `(nginx_enabled) and (ansible_os_family == "Debian")`, apps[1].When)

	require.Len(t, p.Tasks, 1)
	assert.Equal(t, StringList{"restart nginx"}, p.Tasks[0].Notify)
	assert.Equal(t, Condition("(a or b) and (c)"), p.Tasks[0].When)

	assert.Equal(t, StringList{"vars/{{ os }}.yml", "vars/default.yml", "vars/common.yml"}, pb[1].VarsFiles)
	assert.Equal(t, TaskFile("extra.yml"), pb[1].Tasks[0].IncludeTasks)
}

// billionLaughs returns YAML anchors under an ignored play key whose last
// anchor, &l8, expands to 10^9 scalars.
func billionLaughs() string {
	var b strings.Builder
	b.WriteString("  x-anchors:\n")
	b.WriteString("    - &l0 [lol, lol, lol, lol, lol, lol, lol, lol, lol, lol]\n")
	for i := 1; i <= 8; i++ {
		prev := "*l" + string(rune('0'+i-1))
		b.WriteString("    - &l" + string(rune('0'+i)) + " [")
		for j := 0; j < 10; j++ {
			if j > 0 {
				b.WriteString(", ")
			}
			b.WriteString(prev)
		}
		b.WriteString("]\n")
	}
	return b.String()
}

// decodeWithin runs DecodePlaybook and fails the test if it does not return
// within the deadline, so an unbounded alias expansion shows as a failure
// instead of a hung test run.
func decodeWithin(t *testing.T, doc string, d time.Duration) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := DecodePlaybook([]byte(doc))
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		t.Fatal("DecodePlaybook did not return; alias expansion is unbounded")
		return nil
	}
}

// Nested aliases referenced from the tolerant keywords must hit yaml.v3's
// alias-expansion limit instead of being expanded by hand. Synthetic.
func TestTolerantKeywordsBoundAliasExpansion(t *testing.T) {
	for _, tc := range []struct{ name, use string }{
		{"notify", "  tasks:\n    - command: x\n      notify: *l8\n"},
		{"tags", "  tags: *l8\n"},
		{"when", "  tasks:\n    - command: x\n      when: *l8\n"},
		{"vars", "  vars: [*l8]\n"},
		{"environment", "  environment: [*l8]\n"},
		{"become", "  become: *l8\n"},
		{"include_tasks", "  tasks:\n    - include_tasks: *l8\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := "- hosts: all\n" + billionLaughs() + tc.use
			err := decodeWithin(t, doc, 10*time.Second)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "excessive aliasing")
		})
	}
}

// Ordinary anchor reuse still decodes. Synthetic.
func TestTolerantKeywordsFollowAliases(t *testing.T) {
	pb, err := DecodePlaybook([]byte(`
- hosts: all
  x-common:
    - &common {ntp_server: pool.ntp.org, http_port: 80}
    - &handlers [restart nginx, reload firewall]
    - &env {HTTP_PROXY: http://proxy}
    - &cond [a, b]
  vars: *common
  environment: *env
  tasks:
    - command: x
      notify: *handlers
      tags: *handlers
      when: *cond
`))
	require.NoError(t, err)
	require.Len(t, pb, 1)
	p := pb[0]
	assert.Equal(t, Mapping{"ntp_server": "pool.ntp.org", "http_port": 80}, p.Vars)
	assert.Equal(t, map[string]any{"HTTP_PROXY": "http://proxy"}, p.Environment.Values)
	assert.Equal(t, StringList{"restart nginx", "reload firewall"}, p.Tasks[0].Notify)
	assert.Equal(t, TagList{"restart nginx", "reload firewall"}, p.Tasks[0].Tags)
	assert.Equal(t, Condition("(a) and (b)"), p.Tasks[0].When)
}

// Synthetic: the site.yml shape from the playbook reuse docs; no target showed
// this. A play that only imports another playbook keeps the reference, in the
// short and the fully qualified spelling.
func TestPlayImportPlaybook(t *testing.T) {
	pb, err := DecodePlaybook([]byte(`
- import_playbook: web.yml
- ansible.builtin.import_playbook: db.yml
- ansible.legacy.import_playbook: lb.yml
- hosts: all
  tasks: []
`))
	require.NoError(t, err)
	require.Len(t, pb, 4)
	assert.Equal(t, "web.yml", pb[0].ImportPlaybook)
	assert.Equal(t, "db.yml", pb[1].ImportPlaybook)
	assert.Equal(t, "lb.yml", pb[2].ImportPlaybook)
	assert.Equal(t, "", pb[3].ImportPlaybook)
}

// Synthetic: FQCN and ansible.legacy spellings of the include/import keywords;
// no target showed this. They decode into the same fields as the short names
// and do not count as the task's module.
func TestTaskFQCNIncludeKeywords(t *testing.T) {
	tasks, err := DecodeTaskList([]byte(`
- ansible.builtin.include_tasks: setup.yml
- ansible.builtin.import_tasks:
    file: install.yml
- ansible.legacy.include_tasks: legacy.yml
- ansible.builtin.import_playbook: other.yml
- ansible.builtin.include_role:
    name: common
- ansible.legacy.include_playbook: more.yml
`))
	require.NoError(t, err)
	require.Len(t, tasks, 6)

	assert.Equal(t, TaskFile("setup.yml"), tasks[0].IncludeTasks)
	assert.Equal(t, "", tasks[0].Module())
	assert.Empty(t, tasks[0].Action)

	assert.Equal(t, TaskFile("install.yml"), tasks[1].ImportTasks)
	assert.Equal(t, "", tasks[1].Module())

	assert.Equal(t, TaskFile("legacy.yml"), tasks[2].IncludeTasks)
	assert.Equal(t, "other.yml", tasks[3].ImportPlaybook)

	// include_role is a module, not a keyword with its own field.
	assert.Equal(t, "ansible.builtin.include_role", tasks[4].Module())

	assert.Equal(t, "more.yml", tasks[5].IncludePlaybook)
	assert.Equal(t, "", tasks[5].Module())
}

// Synthetic: each case pairs a module with a task keyword that sorts before it
// alphabetically; no target showed this. The keyword must never be reported
// as the module.
func TestTaskModuleSkipsKeywords(t *testing.T) {
	keywords := []string{
		"any_errors_fatal: true",
		"async: 45",
		"become_exe: sudo",
		"check_mode: true",
		"collections: [community.general]",
		"connection: local",
		"debugger: on_failed",
		"delay: 5",
		"delegate_facts: true",
		"diff: false",
		"ignore_unreachable: true",
		"module_defaults: {}",
		"poll: 0",
		"port: 2222",
		"remote_user: admin",
		"retries: 3",
		"throttle: 1",
		"timeout: 30",
		"until: result is success",
		"with_dict: \"{{ users }}\"",
		"with_fileglob: \"*.conf\"",
		"with_nested: [[1], [2]]",
	}
	for _, kw := range keywords {
		t.Run(kw, func(t *testing.T) {
			tasks, err := DecodeTaskList([]byte("- " + kw + "\n  zzz_module:\n    name: nginx\n"))
			require.NoError(t, err)
			require.Len(t, tasks, 1)
			assert.Equal(t, "zzz_module", tasks[0].Module())
			assert.Equal(t, map[string]any{"name": "nginx"}, tasks[0].ModuleArgs())
		})
	}
}

// Synthetic: the action and local_action shorthands from the task keyword
// docs; no target showed this.
func TestTaskActionShorthands(t *testing.T) {
	tests := []struct {
		name   string
		doc    string
		module string
		args   any
	}{
		{"action string", "- action: copy src=a dest=b\n", "copy", "src=a dest=b"},
		{"action module only", "- action: ping\n", "ping", nil},
		{"local_action string", "- local_action: shell echo hi\n", "shell", "echo hi"},
		{"action mapping", "- action:\n    module: copy\n    src: a\n", "copy", map[string]any{"src": "a"}},
		{"local_action mapping", "- local_action:\n    module: ansible.builtin.command\n    cmd: uptime\n", "ansible.builtin.command", map[string]any{"cmd": "uptime"}},
		{"local_action mapping without args", "- local_action:\n    module: ping\n", "ping", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tasks, err := DecodeTaskList([]byte(tt.doc))
			require.NoError(t, err)
			require.Len(t, tasks, 1)
			assert.Equal(t, tt.module, tasks[0].Module())
			assert.Equal(t, tt.args, tasks[0].ModuleArgs())
		})
	}
}

// Synthetic: role application keywords from the role reuse docs; no target
// showed this. Keywords that apply to the role's tasks are not role vars.
func TestRoleApplicationKeywordsAreNotVars(t *testing.T) {
	pb, err := DecodePlaybook([]byte(`
- hosts: web
  roles:
    - role: app
      app_port: 8080
      ignore_errors: true
      no_log: true
      environment: {HTTP_PROXY: http://proxy}
      remote_user: deploy
      connection: ssh
      port: 2222
      run_once: true
      check_mode: false
      diff: true
      any_errors_fatal: true
      ignore_unreachable: true
      delegate_to: localhost
      delegate_facts: true
      become_exe: sudo
      module_defaults: {}
      collections: [community.general]
      debugger: never
      throttle: 2
      timeout: 60
`))
	require.NoError(t, err)
	apps := pb[0].RoleApplications()
	require.Len(t, apps, 1)
	assert.Equal(t, map[string]any{"app_port": 8080}, apps[0].Vars)
}
