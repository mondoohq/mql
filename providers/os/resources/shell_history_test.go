// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

func shellHistoryOf(t *testing.T, fs afero.Fs, platform *inventory.Platform) (*mqlShellHistory, error) {
	runtime := memFSRuntimeOn(t, fs, platform)
	u, err := CreateResource(runtime, "user", map[string]*llx.RawData{
		"name": llx.StringData("alice"), "uid": llx.IntData(1000), "home": llx.StringData("/home/alice"),
	})
	require.NoError(t, err)
	h := u.(*mqlUser).GetShellHistory()
	return h.Data, h.Error
}

func TestShellHistory(t *testing.T) {
	linux := &inventory.Platform{Name: "debian", Family: []string{"linux", "unix", "os"}}

	// Measured: debian:12, 2026-12-25, as described in shellhistory_test.go.
	fs := afero.NewMemMapFs()
	for fixture, p := range map[string]string{"debian12-bash-plain": ".bash_history", "debian12-fish": ".local/share/fish/fish_history"} {
		data, err := os.ReadFile(filepath.Join("shellhistory/testdata", fixture))
		require.NoError(t, err)
		writeMemFSFile(t, fs, "/home/alice/"+p, data)
	}
	h, err := shellHistoryOf(t, fs, linux)
	require.NoError(t, err)
	list := h.GetList()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 22)
	secrets := map[string]int{}
	for _, x := range list.Data {
		c := x.(*mqlShellCommand)
		// bash saved no times, but reads the entered "#1700000000" as the time
		// of the next command
		timed := c.Shell.Data == "fish" || c.Command.Data == "echo endtail"
		assert.Equal(t, timed, !c.ExecutedAt.IsNull(), c.Command.Data)
		if c.PossibleSecret.Data {
			secrets[c.Command.Data]++
		}
		assert.NotContains(t, strings.ToLower(c.Command.Data+c.MqlID()), "fixture")
	}
	assert.Equal(t, map[string]int{"mysql -u root -p<redacted> shop": 2, "export API_TOKEN=<redacted>": 2}, secrets)
	assert.False(t, h.GetTruncated().Data)
	files := h.GetFiles()
	require.NoError(t, files.Error)
	require.Len(t, files.Data, 2)
	assert.Equal(t, "/home/alice/.bash_history", files.Data[0].(*mqlFile).Path.Data)

	// Synthetic: more commands than are listed. The newest are kept.
	fs = afero.NewMemMapFs()
	writeMemFSFile(t, fs, "/home/alice/.bash_history", []byte(strings.Repeat("old\n", 5)+strings.Repeat("new\n", maxShellCommands)))
	h, err = shellHistoryOf(t, fs, linux)
	require.NoError(t, err)
	list = h.GetList()
	require.Len(t, list.Data, maxShellCommands)
	assert.Equal(t, "new", list.Data[0].(*mqlShellCommand).Command.Data)
	assert.True(t, h.GetTruncated().Data)

	// Synthetic: no history, a history that is no regular file, a refusal, and
	// an unsupported platform.
	h, err = shellHistoryOf(t, afero.NewMemMapFs(), linux)
	require.NoError(t, err)
	assert.Empty(t, h.GetList().Data)
	assert.NoError(t, h.GetList().Error)

	fs = afero.NewMemMapFs()
	require.NoError(t, fs.MkdirAll("/home/alice/.bash_history", 0o755))
	h, err = shellHistoryOf(t, fs, linux)
	require.NoError(t, err)
	assert.Empty(t, h.GetFiles().Data)
	assert.NoError(t, h.GetFiles().Error)

	h, err = shellHistoryOf(t, deniedHistoryFs{afero.NewMemMapFs()}, linux)
	require.NoError(t, err)
	assert.ErrorIs(t, h.GetList().Error, llx.ErrForbidden)

	_, err = shellHistoryOf(t, fs, &inventory.Platform{Name: "windows", Family: []string{"windows", "os"}})
	assert.ErrorIs(t, err, llx.ErrNotApplicable)
}

type deniedHistoryFs struct{ afero.Fs }

func (deniedHistoryFs) Stat(p string) (os.FileInfo, error) {
	return nil, &os.PathError{Op: "stat", Path: p, Err: os.ErrPermission}
}

// noSeekFs has files that cannot seek, like those of the Docker API.
type noSeekFs struct{ afero.Fs }

type noSeekFile struct{ afero.File }

func (noSeekFile) Seek(int64, int) (int64, error) { return 0, errors.New("not implemented") }

func (fs noSeekFs) Open(p string) (afero.File, error) {
	f, err := fs.Fs.Open(p)
	return noSeekFile{f}, err
}

// Synthetic: a file longer than the limit. The cut entry is dropped.
func TestReadHistoryFileTail(t *testing.T) {
	fs := afero.NewMemMapFs()
	line := "0123456\n"
	content := "first\n" + strings.Repeat(line, maxShellHistoryBytes/len(line))
	writeMemFSFile(t, fs, "/h", []byte(content))
	for _, f := range []afero.Fs{fs, noSeekFs{fs}} {
		data, cut, found, err := readHistoryFile(f, "/h")
		require.NoError(t, err)
		assert.True(t, cut && found)
		assert.Len(t, data, maxShellHistoryBytes-len(line))
		assert.True(t, strings.HasPrefix(string(data), line))
	}
}
