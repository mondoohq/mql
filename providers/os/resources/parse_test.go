// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

func TestParseJsonParamsRepairsMalformedApparmorOutput(t *testing.T) {
	content := `{"version": "1", "profiles": {, "/usr/bin/man": "complain"}, "processes": {], "/usr/sbin/chronyd": [{"profile": "/usr/sbin/chronyd", "pid": "339", "status": "unconfined"}]}}`

	res, err := (&mqlParseJson{}).params(content)
	require.NoError(t, err)

	params := res.(map[string]any)
	assert.Equal(t, "1", params["version"])

	profiles := params["profiles"].(map[string]any)
	assert.Equal(t, "complain", profiles["/usr/bin/man"])

	processes := params["processes"].(map[string]any)
	chronyd := processes["/usr/sbin/chronyd"].([]any)
	require.Len(t, chronyd, 1)

	proc := chronyd[0].(map[string]any)
	assert.Equal(t, "/usr/sbin/chronyd", proc["profile"])
	assert.Equal(t, "339", proc["pid"])
	assert.Equal(t, "unconfined", proc["status"])
}

func TestParseJsonParamsRejectsUnrepairableJSON(t *testing.T) {
	_, err := (&mqlParseJson{}).params(`{"version": nope}`)
	require.Error(t, err)
}

// parseCertificatesOnMock creates parse.certificates(path) on a mock
// connection holding files, the way a query does.
func parseCertificatesOnMock(t *testing.T, path string, files map[string]*mock.MockFileData) *mqlParseCertificates {
	t.Helper()
	runtime := newDeniedDirRuntime(t, &mock.TomlData{Files: files})
	raw, err := NewResource(runtime, "parse.certificates", map[string]*llx.RawData{"path": llx.StringData(path)})
	require.NoError(t, err)
	return raw.(*mqlParseCertificates)
}

// Synthetic: a path with no file names the path instead of reporting a
// bundle with invalid PEM data (#12319).
func TestParseCertificates_MissingFile(t *testing.T) {
	const path = "/etc/ssl/does-not-exist.pem"

	t.Run("v13 behavior", func(t *testing.T) {
		withStructuredErrors(t, false)
		res := parseCertificatesOnMock(t, path, map[string]*mock.MockFileData{}).GetContent()
		require.Error(t, res.Error)
		assert.Equal(t, "parse.certificates: "+path+" does not exist", res.Error.Error())
		assert.False(t, errors.Is(res.Error, llx.ErrNotFound))
	})

	t.Run("structured errors", func(t *testing.T) {
		withStructuredErrors(t, true)
		pc := parseCertificatesOnMock(t, path, map[string]*mock.MockFileData{})
		res := pc.GetContent()
		require.Error(t, res.Error)
		assert.Contains(t, res.Error.Error(), "parse.certificates: "+path+" does not exist")
		assert.True(t, errors.Is(res.Error, llx.ErrNotFound), "a missing file is NotFound")
		assert.True(t, errors.Is(pc.GetList().Error, llx.ErrNotFound), "list carries the same error")
	})
}

// Synthetic: an empty file that exists is still the parser's error.
func TestParseCertificates_EmptyFile(t *testing.T) {
	const path = "/etc/ssl/empty.pem"
	pc := parseCertificatesOnMock(t, path, map[string]*mock.MockFileData{
		path: {Path: path, StatData: mock.FileInfo{Mode: 0o644}, Content: ""},
	})
	res := pc.GetContent()
	require.NoError(t, res.Error)
	assert.Equal(t, "", res.Data)
}
