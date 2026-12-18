// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// execLookup reports the paths in executables as executable files, the way
// executableLookup answers for a host that has exactly those.
func execLookup(executables ...string) func(string) (bool, error) {
	set := map[string]bool{}
	for _, e := range executables {
		set[e] = true
	}
	return func(p string) (bool, error) { return set[p], nil }
}

func TestShellLineFiles(t *testing.T) {
	executables := []string{
		"/usr/local/bin/backup",
		"/usr/bin/report",
		"/usr/bin/cmd",
		"/opt/bin/cmd",
		"/usr/bin/logrotate",
		"/usr/bin/run-parts",
		"/usr/bin/flock",
		"/usr/bin/env",
		"/usr/bin/sudo",
		"/usr/bin/su",
		"/usr/bin/nice",
		"/usr/bin/ionice",
		"/usr/bin/nohup",
		"/usr/bin/timeout",
		"/usr/bin/chronic",
		"/usr/bin/setsid",
		"/usr/bin/systemd-cat",
		"/usr/bin/python3",
		"/usr/bin/perl",
		"/usr/bin/ruby",
		"/usr/bin/php8.3",
		"/usr/bin/node",
		"/usr/bin/sh",
		"/usr/bin/bash",
		"/usr/bin/cat",
		"/usr/bin/wget",
		"/usr/bin/find",
		"/usr/bin/test",
		"/usr/bin/pwd",
	}
	none := []string{}
	tests := []struct {
		name    string
		path    []string
		command string
		want    []string
	}{
		// Measured: Ubuntu 24.04.5 LTS (arm64), /etc/cron.d/e2scrub_all from
		// e2fsprogs 1.47.0-2.4~exp1ubuntu4.1, read with grep, 2026-12-09.
		{
			name:    "e2scrub_all cron.d guard and assignment",
			command: "test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/aarch64-linux-gnu/e2fsprogs/e2scrub_all_cron",
			want:    []string{"/usr/lib/aarch64-linux-gnu/e2fsprogs/e2scrub_all_cron"},
		},
		{
			name:    "e2scrub_all cron.d second line",
			command: "test -e /run/systemd/system || SERVICE_MODE=1 /sbin/e2scrub_all -A -r",
			want:    []string{"/sbin/e2scrub_all"},
		},
		// Measured: Ubuntu 24.04.5 LTS, /etc/crontab from cron
		// 3.0pl1-184ubuntu2, read with grep, 2026-12-09. The file sets no
		// PATH, run-parts is /usr/bin/run-parts, and `command -v run-parts`
		// under PATH=/usr/bin:/bin in the group prints that path.
		{
			name:    "ubuntu crontab hourly",
			command: "cd / && run-parts --report /etc/cron.hourly",
			want:    []string{"/usr/bin/run-parts", "/etc/cron.hourly"},
		},
		{
			name:    "ubuntu crontab daily, anacron guard with a group",
			command: "test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }",
			want:    []string{"/usr/bin/run-parts", "/etc/cron.daily"},
		},
		// Measured: Debian 13, /etc/crontab from cron 3.0pl1-197, read with
		// grep, 2026-12-09. The file sets the PATH below; /usr/local/sbin,
		// /usr/local/bin and /usr/sbin hold no run-parts.
		{
			name:    "debian crontab weekly with the PATH the file sets",
			path:    []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"},
			command: "test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }",
			want:    []string{"/usr/bin/run-parts", "/etc/cron.weekly"},
		},
		// Synthetic: the same guard with a subshell, as older Debian
		// releases wrote it.
		{
			name:    "anacron guard with a subshell",
			command: "test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )",
			want:    []string{"/usr/bin/run-parts", "/etc/cron.daily"},
		},
		// Synthetic: a guard followed by an if, the form of Debian's php
		// cron.d file.
		{
			name:    "guard then if",
			command: "[ -x /usr/lib/php/sessionclean ] && if [ ! -d /run/systemd/system ]; then /usr/lib/php/sessionclean; fi",
			want:    []string{"/usr/lib/php/sessionclean"},
		},

		// Synthetic: absolute paths and PATH lookup.
		{name: "absolute path", command: "/opt/fb/backup.sh", want: []string{"/opt/fb/backup.sh"}},
		{name: "absolute path with redirections", command: "/opt/fb/backup.sh >/dev/null 2>&1", want: []string{"/opt/fb/backup.sh"}},
		{name: "redirection before the command", command: ">/tmp/log /opt/x", want: []string{"/opt/x"}},
		{name: "quoted path with a space", command: `"/opt/my app/run" now`, want: []string{"/opt/my app/run"}},
		{name: "bare name in crontab PATH", path: []string{"/usr/local/bin"}, command: "backup", want: []string{"/usr/local/bin/backup"}},
		{name: "bare name in a later PATH entry", path: []string{"/usr/local/bin", "/usr/bin"}, command: "report --all", want: []string{"/usr/bin/report"}},
		{name: "bare name in the cron default PATH", command: "logrotate /etc/logrotate.conf", want: []string{"/usr/bin/logrotate"}},
		{name: "bare name found in no PATH directory", path: []string{"/usr/local/bin", "/usr/bin"}, command: "missing", want: none},
		{name: "relative PATH entry before the match", path: []string{".", "/usr/bin"}, command: "report", want: none},
		{name: "assignment prefix", command: "FOO=1 cmd", want: []string{"/usr/bin/cmd"}},
		{name: "PATH assignment prefix changes the lookup", command: "PATH=/opt/bin cmd", want: []string{"/opt/bin/cmd"}},
		{name: "PATH assignment prefix lasts for its command only", command: "PATH=/opt/bin cmd; cmd", want: []string{"/opt/bin/cmd", "/usr/bin/cmd"}},
		{name: "PATH assignment on its own lasts", command: "PATH=/opt/bin; cmd", want: []string{"/opt/bin/cmd"}},
		{name: "exported PATH lasts", command: "export PATH=/opt/bin && cmd", want: []string{"/opt/bin/cmd"}},
		{name: "PATH from a variable is not known", command: "PATH=$HOME/bin:$PATH; cmd; /opt/x", want: []string{"/opt/x"}},
		{name: "PATH prefix reaches sh -c", command: "PATH=/opt/bin:/usr/bin sh -c 'cmd'", want: []string{"/usr/bin/sh", "/opt/bin/cmd"}},
		{name: "PATH prefix reaches a wrapped command", command: "PATH=/opt/bin:/usr/bin nice cmd", want: []string{"/usr/bin/nice", "/opt/bin/cmd"}},
		{name: "assignment from a variable", command: "FOO=$BAR cmd", want: []string{"/usr/bin/cmd"}},
		{name: "assignment only", command: "FOO=1", want: none},

		// Synthetic: every command of the line.
		{name: "pipeline", command: "cat /etc/x | /opt/writable/y", want: []string{"/usr/bin/cat", "/opt/writable/y"}},
		{name: "sequence", command: "/opt/a; /opt/b && /opt/c || /opt/d & /opt/e", want: []string{"/opt/a", "/opt/b", "/opt/c", "/opt/d", "/opt/e"}},
		{name: "download piped to a shell", command: "wget -qO- http://localhost/x | sh", want: []string{"/usr/bin/wget", "/usr/bin/sh"}},
		{name: "same file twice", command: "/opt/a; /opt/a", want: []string{"/opt/a"}},
		{name: "group", command: "{ /opt/x; }", want: []string{"/opt/x"}},
		{name: "subshell", command: "(cd /x && ./y)", want: []string{"/x/y"}},
		{name: "if", command: "if /opt/check; then /opt/x; else /opt/y; fi", want: []string{"/opt/check", "/opt/x", "/opt/y"}},
		{name: "loop", command: "for f in a b; do /opt/x $f; done", want: []string{"/opt/x"}},
		{name: "negation", command: "! /opt/x", want: []string{"/opt/x"}},
		{name: "test by path", command: "/usr/bin/test -x /a && /opt/b", want: []string{"/usr/bin/test", "/opt/b"}},
		{name: "guard without a following command", command: "test -x /usr/bin/x", want: none},
		{name: "words of a [[ ]] condition are not commands", command: "[[ -f /a || /opt/no ]] && /opt/yes", want: []string{"/opt/yes"}},
		{name: "case is not followed", command: "/opt/a; case x in x) /opt/b;; esac", want: []string{"/opt/a"}},
		{name: "comment", command: "/opt/a # /opt/b", want: []string{"/opt/a"}},

		// Synthetic: relative paths and cd.
		{name: "cd then relative path", command: "cd /x && ./y", want: []string{"/x/y"}},
		{name: "cd then relative path after ;", command: "cd /x; ./y", want: []string{"/x/y"}},
		{name: "cd then a relative cd", command: "cd /x && cd y && ./z", want: []string{"/x/y/z"}},
		{name: "cd to a relative directory", command: "cd x && ./y", want: none},
		{name: "cd to a variable", command: "cd /x; cd $D; ./y", want: none},
		{name: "cd that failed", command: "cd /x || ./y", want: none},
		{name: "cd that may not have run", command: "test -d /x && cd /x; ./y", want: none},
		{name: "cd in a group holds for its && chain only", command: "/opt/a || { cd /x && ./y; }; ./z", want: []string{"/opt/a", "/x/y"}},
		{name: "cd in a subshell ends with it", command: "( cd /x && ./y ); ./z", want: []string{"/x/y"}},
		{name: "relative path", command: "./y", want: none},
		{name: "relative path with a directory", command: "bin/y", want: none},

		// Synthetic: run-parts.
		{name: "run-parts", command: "run-parts /etc/cron.daily", want: []string{"/usr/bin/run-parts", "/etc/cron.daily"}},
		{name: "run-parts by absolute path with options", command: "/bin/run-parts --lsbsysinit -a start /etc/cron.weekly", want: []string{"/bin/run-parts", "/etc/cron.weekly"}},
		{name: "run-parts --test runs nothing", command: "run-parts --test /etc/cron.daily", want: []string{"/usr/bin/run-parts"}},
		{name: "run-parts relative directory", command: "run-parts cron.daily", want: []string{"/usr/bin/run-parts"}},

		// Synthetic: shells.
		{name: "sh -c", command: "sh -c '/opt/a.sh --flag'", want: []string{"/usr/bin/sh", "/opt/a.sh"}},
		{name: "sh -c with several commands", command: "sh -c 'cd /opt && ./x; /opt/y | /opt/z'", want: []string{"/usr/bin/sh", "/opt/x", "/opt/y", "/opt/z"}},
		{name: "nested sh -c", command: `sh -c 'bash -c "/opt/y"'`, want: []string{"/usr/bin/sh", "/usr/bin/bash", "/opt/y"}},
		{name: "bash -lc reads the profile, PATH is not known", command: `/bin/bash -lc "/opt/b.sh; cmd"`, want: []string{"/bin/bash", "/opt/b.sh"}},
		{name: "sh -c with a bare name", command: "sh -c 'report'", want: []string{"/usr/bin/sh", "/usr/bin/report"}},
		{name: "bash with a script", command: "bash /opt/c.sh arg", want: []string{"/usr/bin/bash", "/opt/c.sh"}},
		{name: "bash with a relative script", command: "bash c.sh", want: []string{"/usr/bin/bash"}},
		{name: "cd then a script in that directory", command: "cd /opt && sh ./run.sh", want: []string{"/usr/bin/sh", "/opt/run.sh"}},
		{name: "sh -c with a variable", command: `sh -c "$CMD"`, want: []string{"/usr/bin/sh"}},
		{name: "sh -o option", command: "sh -o errexit /opt/c.sh", want: []string{"/usr/bin/sh"}},
		{name: "sh -s reads its commands from standard input", command: "sh -s /opt/x", want: []string{"/usr/bin/sh"}},
		{name: "bash long option", command: "bash --login -c /opt/x", want: []string{"/usr/bin/bash"}},
		{name: "sourced file", command: ". /opt/env; cmd", want: []string{"/opt/env", "/usr/bin/cmd"}},
		{name: "source", command: "source /opt/env.sh && /opt/x", want: []string{"/opt/env.sh", "/opt/x"}},
		{name: "exec", command: "exec /opt/x", want: []string{"/opt/x"}},
		{name: "command", command: "command /opt/x", want: []string{"/opt/x"}},
		{name: "command -v runs nothing", command: "command -v cmd", want: none},

		// Synthetic: wrappers give the wrapper and its command.
		{name: "flock", command: "/usr/bin/flock -n /run/lock /opt/script.sh", want: []string{"/usr/bin/flock", "/opt/script.sh"}},
		{name: "flock with a timeout and a bare name", command: "flock -w 10 /run/lock cmd arg", want: []string{"/usr/bin/flock", "/usr/bin/cmd"}},
		{name: "flock -c", command: "flock /run/lock -c '/opt/a && /opt/b'", want: []string{"/usr/bin/flock", "/opt/a", "/opt/b"}},
		{name: "flock unknown option", command: "flock --bogus /run/lock /opt/x", want: []string{"/usr/bin/flock"}},
		{name: "sudo", command: "sudo -u app /opt/x", want: []string{"/usr/bin/sudo", "/opt/x"}},
		{name: "sudo looks a bare name up in its own PATH", command: "sudo -n cmd", want: []string{"/usr/bin/sudo"}},
		{name: "sudo -i hands the command to a login shell", command: "sudo -i /opt/x", want: []string{"/usr/bin/sudo"}},
		{name: "su -c", command: "su - app -c '/opt/x --now'", want: []string{"/usr/bin/su", "/opt/x"}},
		{name: "su -c with a bare name", command: "su app -c 'cmd'", want: []string{"/usr/bin/su"}},
		{name: "su without a command", command: "su - app", want: []string{"/usr/bin/su"}},
		{name: "env with assignments", command: "env FOO=1 /opt/x", want: []string{"/usr/bin/env", "/opt/x"}},
		{name: "env with an interpreter", command: "/usr/bin/env python3 /opt/x.py", want: []string{"/usr/bin/env", "/usr/bin/python3", "/opt/x.py"}},
		{name: "env sets the PATH of its command", command: "env PATH=/opt/bin cmd", want: []string{"/usr/bin/env", "/opt/bin/cmd"}},
		{name: "env -u", command: "env -i -u FOO /opt/x", want: []string{"/usr/bin/env", "/opt/x"}},
		{name: "env -S is not followed", command: "env -S '/opt/x a'", want: []string{"/usr/bin/env"}},
		{name: "nice", command: "nice -n 10 /opt/x", want: []string{"/usr/bin/nice", "/opt/x"}},
		{name: "nice with an attached value", command: "nice -n10 /opt/x", want: []string{"/usr/bin/nice", "/opt/x"}},
		{name: "nice with a number", command: "nice -19 /opt/x", want: []string{"/usr/bin/nice", "/opt/x"}},
		{name: "nice with a long option", command: "nice --adjustment=5 /opt/x", want: []string{"/usr/bin/nice", "/opt/x"}},
		{name: "ionice", command: "ionice -c3 /opt/x", want: []string{"/usr/bin/ionice", "/opt/x"}},
		{name: "ionice on a process runs nothing", command: "ionice -p 1", want: []string{"/usr/bin/ionice"}},
		{name: "nohup", command: "nohup /opt/x &", want: []string{"/usr/bin/nohup", "/opt/x"}},
		{name: "timeout", command: "timeout -k 5 30 /opt/x", want: []string{"/usr/bin/timeout", "/opt/x"}},
		{name: "timeout without a command", command: "timeout 30", want: []string{"/usr/bin/timeout"}},
		{name: "chronic", command: "chronic /opt/x", want: []string{"/usr/bin/chronic", "/opt/x"}},
		{name: "setsid", command: "setsid -f /opt/x", want: []string{"/usr/bin/setsid", "/opt/x"}},
		{name: "systemd-cat", command: "systemd-cat -t job /opt/x", want: []string{"/usr/bin/systemd-cat", "/opt/x"}},
		{name: "stacked wrappers", command: "nice ionice -c3 flock -n /run/l timeout 60 /opt/x", want: []string{"/usr/bin/nice", "/usr/bin/ionice", "/usr/bin/flock", "/usr/bin/timeout", "/opt/x"}},
		{name: "wrapper option from a variable", command: "nice $OPTS /opt/x", want: []string{"/usr/bin/nice"}},
		{name: "wrapper that is not known", command: "find /tmp -mtime +7 -exec /opt/x {} \\;", want: []string{"/usr/bin/find"}},
		{name: "wrapped builtin is the file", command: "nice pwd", want: []string{"/usr/bin/nice", "/usr/bin/pwd"}},

		// Synthetic: interpreters give the interpreter and its script.
		{name: "python", command: "python3 /opt/x.py --arg", want: []string{"/usr/bin/python3", "/opt/x.py"}},
		{name: "python -u", command: "python3 -u /opt/x.py", want: []string{"/usr/bin/python3", "/opt/x.py"}},
		{name: "python -m names no file", command: "python3 -m http.server", want: []string{"/usr/bin/python3"}},
		{name: "python -c names no file", command: "python3 -c 'print(1)' /opt/x.py", want: []string{"/usr/bin/python3"}},
		{name: "python script in the cd directory", command: "cd /srv/app && python3 manage.py", want: []string{"/usr/bin/python3", "/srv/app/manage.py"}},
		{name: "python script in an unknown directory", command: "python3 manage.py", want: []string{"/usr/bin/python3"}},
		{name: "perl", command: "perl -w /opt/x.pl", want: []string{"/usr/bin/perl", "/opt/x.pl"}},
		{name: "perl -e names no file", command: "perl -e 'print 1'", want: []string{"/usr/bin/perl"}},
		{name: "ruby", command: "ruby /opt/x.rb", want: []string{"/usr/bin/ruby", "/opt/x.rb"}},
		{name: "php by version and path", command: "/usr/bin/php8.3 -f /opt/x.php", want: []string{"/usr/bin/php8.3", "/opt/x.php"}},
		{name: "node", command: "node /opt/x.js", want: []string{"/usr/bin/node", "/opt/x.js"}},

		// Synthetic: what the line does not determine adds nothing.
		{name: "variable", command: "$HOME/bin/x", want: none},
		{name: "braced variable", command: "${X}/run", want: none},
		{name: "command substitution", command: "$(which x) && /opt/y", want: []string{"/opt/y"}},
		{name: "command substitution as an argument", command: `/opt/x "$(date +%F; echo /opt/no)" | /opt/y`, want: []string{"/opt/x", "/opt/y"}},
		{name: "parameter expansion with ) inside a command substitution", command: "/opt/x $(echo ${v:-)}; /opt/no) && /opt/y", want: []string{"/opt/x", "/opt/y"}},
		{name: "backquotes", command: "`which x`", want: none},
		{name: "tilde", command: "~/bin/x", want: none},
		{name: "glob", command: "/opt/x[12]", want: none},
		{name: "brace expansion", command: "/opt/{a,b}/run", want: none},
		{name: "builtin", command: "echo hi; pwd; eval /opt/x", want: none},
		{name: "process substitution", command: "/opt/x <(/opt/y)", want: none},
		{name: "function definition", command: "f() { /opt/x; }; f", want: none},
		{name: "unclosed quote", command: "'/usr/bin/x", want: none},
		{name: "empty", command: "", want: none},
		{name: "comment only", command: "# /usr/bin/x", want: none},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := tt.path
			if p == nil {
				p = cronDefaultPath
			}
			r := execResolver{lookup: execLookup(executables...)}
			got, err := r.shellLineFiles(tt.command, execContext{path: p})
			require.NoError(t, err)
			if got == nil {
				got = []string{}
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

// Synthetic: a PATH directory the scan may not search is an error, since the
// file may be there.
func TestShellLineFilesForbiddenLookup(t *testing.T) {
	r := execResolver{
		lookup: func(p string) (bool, error) {
			return false, llx.Forbidden(errors.New("cannot look up " + p))
		},
	}
	_, err := r.shellLineFiles("/opt/a; report", execContext{path: []string{"/usr/bin"}})
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrForbidden))

	// an absolute path needs no lookup
	got, err := r.shellLineFiles("/opt/a", execContext{path: []string{"/usr/bin"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"/opt/a"}, got)
}

// Synthetic: a command no shell interprets has no builtins, assignments or
// operators; its words are taken as given.
func TestArgvFiles(t *testing.T) {
	lit := func(words ...string) []execWord {
		out := make([]execWord, 0, len(words))
		for _, w := range words {
			out = append(out, execWord{text: w, literal: true})
		}
		return out
	}
	r := execResolver{lookup: execLookup("/usr/bin/echo", "/usr/bin/sh", "/usr/local/bin/tool")}
	ctx := execContext{path: []string{"/usr/local/bin", "/usr/bin"}}

	got, err := r.argvFiles([][]execWord{
		lit("echo", "hi", ";", "/opt/not-a-command"),
		lit("tool"),
		lit("/usr/bin/sh", "-c", "exec /opt/app/run --port 80"),
		lit("missing"),
		lit("bin/relative"),
		{{text: "${BIN}", literal: false}, {text: "/opt/arg", literal: true}},
	}, ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{"/usr/bin/echo", "/usr/local/bin/tool", "/usr/bin/sh", "/opt/app/run"}, got)
}

// Synthetic: where each expansion ends, as the shell reads it.
func TestSkipShellSubstitution(t *testing.T) {
	tests := []struct {
		in   string
		want string // the expansion at the start of in; "" when not closed
	}{
		{in: "$HOME/x", want: "$"},
		{in: "${X}/run", want: "${X}"},
		{in: "${v:-}}", want: "${v:-}"},
		{in: "${a:-${b}}x", want: "${a:-${b}}"},
		{in: "${v:-')'}x", want: "${v:-')'}"},
		{in: "$(echo ${v:-)}) x", want: "$(echo ${v:-)})"},
		{in: "$(echo \")\") x", want: "$(echo \")\")"},
		{in: "$(echo $(date) `id`) x", want: "$(echo $(date) `id`)"},
		{in: "$((1 + (2 * 3))) x", want: "$((1 + (2 * 3)))"},
		{in: "$(echo ')') x", want: "$(echo ')')"},
		{in: "`echo \\`` x", want: "`echo \\``"},
		{in: "$(echo ${v", want: ""},
		{in: "${v:-$(x}", want: ""},
		{in: "$(echo \"x)", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			after, ok := skipShellSubstitution(tt.in, 0)
			if tt.want == "" {
				assert.False(t, ok)
				return
			}
			require.True(t, ok)
			assert.Equal(t, tt.want, tt.in[:after])
		})
	}
}
