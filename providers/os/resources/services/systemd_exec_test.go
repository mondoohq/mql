// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package services

import (
	"errors"
	"os"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// execTexts renders commands as their words, with a word systemd expands
// in angle brackets.
func execTexts(commands [][]SystemdExecWord) [][]string {
	out := [][]string{}
	for _, c := range commands {
		words := []string{}
		for _, w := range c {
			if w.Literal {
				words = append(words, w.Text)
			} else {
				words = append(words, "<"+w.Text+">")
			}
		}
		out = append(out, words)
	}
	return out
}

func readExec(t *testing.T, contents ...string) *SystemdExec {
	t.Helper()
	fs := afero.NewMemMapFs()
	var files []string
	for i, c := range contents {
		p := "/u/" + string(rune('a'+i))
		require.NoError(t, afero.WriteFile(fs, p, []byte(c), 0o644))
		files = append(files, p)
	}
	exec, err := ReadSystemdExec(fs, files)
	require.NoError(t, err)
	return exec
}

func TestReadSystemdExec(t *testing.T) {
	t.Run("prefixes", func(t *testing.T) {
		// Synthetic: every prefix systemd.service(5) lists
		exec := readExec(t, "[Service]\n"+
			"ExecStart=-/sbin/modprobe overlay\n"+
			"ExecStart=@/usr/bin/dbus-daemon @dbus-daemon --system\n"+
			"ExecStart=+/usr/sbin/a --x\n"+
			"ExecStart=!/usr/sbin/b\n"+
			"ExecStart=!!/usr/sbin/c\n"+
			"ExecStart=:/usr/sbin/d\n"+
			"ExecStart=-+/usr/sbin/e\n"+
			"ExecStart=|echo hi\n"+
			"ExecStart=\"-/opt/quoted\"\n")
		assert.Equal(t, [][]string{
			{"/sbin/modprobe", "overlay"},
			{"/usr/bin/dbus-daemon", "--system"},
			{"/usr/sbin/a", "--x"},
			{"/usr/sbin/b"},
			{"/usr/sbin/c"},
			{"/usr/sbin/d"},
			{"/usr/sbin/e"},
			{"-/opt/quoted"},
		}, execTexts(exec.Commands))
	})

	t.Run("several commands in one line", func(t *testing.T) {
		// Synthetic: a ";" word separates commands, an escaped or quoted
		// one is an argument
		exec := readExec(t, "[Service]\n"+
			"ExecStart=/usr/bin/a x ; /usr/bin/b y\n"+
			"ExecStart=/bin/echo one \\; /opt/not-a-command\n"+
			"ExecStart=/bin/echo ';' /opt/not-a-command\n"+
			"ExecStart=/bin/a;/bin/b\n")
		assert.Equal(t, [][]string{
			{"/usr/bin/a", "x"},
			{"/usr/bin/b", "y"},
			{"/bin/echo", "one", ";", "/opt/not-a-command"},
			{"/bin/echo", ";", "/opt/not-a-command"},
			{"/bin/a;/bin/b"},
		}, execTexts(exec.Commands))
	})

	t.Run("quotes and escapes", func(t *testing.T) {
		// Synthetic
		exec := readExec(t, "[Service]\n"+
			"ExecStart=\"/opt/my app/x\" y\n"+
			"ExecStart=/opt/a\\x20b/x \\101 c\\td\n"+
			"ExecStart=/opt/x \"a \\\" b\" ; /opt/y\n"+
			"ExecStart=/opt/open 'quote\n")
		assert.Equal(t, [][]string{
			{"/opt/my app/x", "y"},
			{"/opt/a b/x", "A", "c\td"},
			{"/opt/x", "a \" b"},
			{"/opt/y"},
		}, execTexts(exec.Commands))
	})

	t.Run("variables and specifiers", func(t *testing.T) {
		// Synthetic
		exec := readExec(t, "[Service]\n"+
			"ExecStart=/opt/%i/x ${OPTS} $$HOME 100%% '$A'\n")
		assert.Equal(t, [][]string{
			{"</opt/%i/x>", "<${OPTS}>", "$HOME", "100%", "<$A>"},
		}, execTexts(exec.Commands))
	})

	t.Run("comments and continuation lines", func(t *testing.T) {
		// Synthetic: a comment line is dropped wherever it stands, so one
		// ending in a backslash does not take the next line with it and one
		// inside a continued setting does not end the setting
		exec := readExec(t, "[Service]\n"+
			"#ExecStart=/opt/old \\\n"+
			"ExecStart=/opt/real \\\n"+
			"  # --not-an-argument\n"+
			"  ; neither\n"+
			"  --flag\n"+
			"ExecStop=/opt/stop\n")
		assert.Equal(t, [][]string{
			{"/opt/real", "--flag"},
			{"/opt/stop"},
		}, execTexts(exec.Commands))
	})

	t.Run("settings in the order a unit runs them, reset by an empty assignment", func(t *testing.T) {
		// Synthetic
		exec := readExec(t,
			"[Unit]\nExecStart=/opt/unit-section\n"+
				"[Service]\nExecStopPost=/opt/z\nExecStart=/opt/s1\nExecStart=/opt/s2\nExecCondition=/opt/c\n"+
				"ExecStartPre=/opt/pre\nExecStartPost=/opt/post\nExecReload=/opt/reload\nExecStop=/opt/stop\n"+
				"ExecSearchPath=/opt/one:/opt/two\nExecMainPID=1\n",
			"[Service]\nExecStart=\nExecStart=/opt/s3\nExecSearchPath=/opt/three\n")
		assert.Equal(t, [][]string{
			{"/opt/c"}, {"/opt/pre"}, {"/opt/s3"}, {"/opt/post"}, {"/opt/reload"}, {"/opt/stop"}, {"/opt/z"},
		}, execTexts(exec.Commands))
		assert.Equal(t, []string{"/opt/one", "/opt/two", "/opt/three"}, exec.SearchPath)

		exec = readExec(t, "[Service]\nExecSearchPath=/opt/one\nExecSearchPath=\nExecStart=/opt/x\n")
		assert.Nil(t, exec.SearchPath)
	})

	t.Run("socket unit", func(t *testing.T) {
		// Synthetic
		exec := readExec(t, "[Socket]\nListenStream=/run/x.sock\nExecStartPre=/opt/prep\nExecStopPre=/opt/stop\n")
		assert.Equal(t, [][]string{{"/opt/prep"}, {"/opt/stop"}}, execTexts(exec.Commands))
	})

	t.Run("files", func(t *testing.T) {
		// Synthetic: a file that is gone is skipped, one that cannot be
		// read or parsed is an error
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, "/u/a", []byte("[Service]\nExecStart=/opt/x\n"), 0o644))
		exec, err := ReadSystemdExec(fs, []string{"/u/a", "/u/gone"})
		require.NoError(t, err)
		assert.Equal(t, [][]string{{"/opt/x"}}, execTexts(exec.Commands))

		_, err = ReadSystemdExec(deniedOpenFs{Fs: fs, path: "/u/a"}, []string{"/u/a"})
		require.Error(t, err)
		assert.True(t, errors.Is(err, os.ErrPermission))

		require.NoError(t, afero.WriteFile(fs, "/u/bad", []byte("[Service\nExecStart=/opt/x\n"), 0o644))
		_, err = ReadSystemdExec(fs, []string{"/u/bad"})
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrSystemdUnitMalformed))
	})
}

// deniedOpenFs refuses to open one path.
type deniedOpenFs struct {
	afero.Fs
	path string
}

func (f deniedOpenFs) Open(name string) (afero.File, error) {
	if name == f.path {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrPermission}
	}
	return f.Fs.Open(name)
}

// Synthetic: the unit manager of a filesystem reports the drop-ins it applied
// and a drop-in directory it could not list.
func TestSystemdFSUnitDropInPaths(t *testing.T) {
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, "/usr/lib/systemd/system/app.service", []byte("[Service]\nExecStart=/opt/app\n"), 0o644))
	require.NoError(t, afero.WriteFile(fs, "/usr/lib/systemd/system/app.service.d/10-a.conf", []byte("[Service]\nUser=app\n"), 0o644))
	require.NoError(t, afero.WriteFile(fs, "/etc/systemd/system/app.service.d/20-b.conf", []byte("[Service]\nGroup=app\n"), 0o644))

	u, err := (&SystemdFSUnitManager{Fs: fs}).Get("app.service")
	require.NoError(t, err)
	assert.Equal(t, []string{
		"/usr/lib/systemd/system/app.service.d/10-a.conf",
		"/etc/systemd/system/app.service.d/20-b.conf",
	}, u.DropInPaths)
	assert.NoError(t, u.DropInError)

	u, err = (&SystemdFSUnitManager{Fs: deniedOpenFs{Fs: fs, path: "/etc/systemd/system/app.service.d"}}).Get("app.service")
	require.NoError(t, err)
	assert.Equal(t, []string{"/usr/lib/systemd/system/app.service.d/10-a.conf"}, u.DropInPaths)
	require.Error(t, u.DropInError)
	assert.True(t, errors.Is(u.DropInError, os.ErrPermission))
}

// Synthetic: a commented-out setting that ends in a backslash does not take
// the next line with it.
func TestSystemdFSUnitCommentWithBackslash(t *testing.T) {
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, "/etc/systemd/system/app.service",
		[]byte("[Service]\n#ExecStart=/opt/old \\\nExecStart=/opt/real --flag\n"), 0o644))
	u, err := (&SystemdFSUnitManager{Fs: fs}).Get("app.service")
	require.NoError(t, err)
	assert.Equal(t, "/opt/real --flag", u.ExecStart)
}
