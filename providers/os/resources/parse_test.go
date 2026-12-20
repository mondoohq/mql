// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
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

// parseOnMock creates resource (parse.ini, parse.yaml, ...) with args on a
// mock connection holding files, the way a query does.
func parseOnMock(t *testing.T, resource string, args map[string]*llx.RawData, files map[string]*mock.MockFileData) plugin.Resource {
	t.Helper()
	runtime := newDeniedDirRuntime(t, &mock.TomlData{Files: files})
	raw, err := NewResource(runtime, resource, args)
	require.NoError(t, err)
	return raw
}

// Synthetic: no target needed; a path with no file behind it. file.content is
// null there, and every parse resource reports null content and null parsed
// fields instead of parsing "" into {} (#13333).
func TestParse_MissingFileIsNull(t *testing.T) {
	path := llx.StringData("/nonexistent")
	noFiles := map[string]*mock.MockFileData{}

	t.Run("ini", func(t *testing.T) {
		r := parseOnMock(t, "parse.ini", map[string]*llx.RawData{"path": path}, noFiles).(*mqlParseIni)
		content := r.GetContent()
		require.NoError(t, content.Error)
		assert.True(t, content.IsNull(), "content")
		sections := r.GetSections()
		require.NoError(t, sections.Error)
		assert.True(t, sections.IsNull(), "sections")
		params := r.GetParams()
		require.NoError(t, params.Error)
		assert.True(t, params.IsNull(), "params")
	})

	t.Run("json", func(t *testing.T) {
		r := parseOnMock(t, "parse.json", map[string]*llx.RawData{"path": path}, noFiles).(*mqlParseJson)
		assert.True(t, r.GetContent().IsNull(), "content")
		params := r.GetParams()
		require.NoError(t, params.Error)
		assert.True(t, params.IsNull(), "params")
	})

	t.Run("xml", func(t *testing.T) {
		r := parseOnMock(t, "parse.xml", map[string]*llx.RawData{"path": path}, noFiles).(*mqlParseXml)
		assert.True(t, r.GetContent().IsNull(), "content")
		params := r.GetParams()
		require.NoError(t, params.Error)
		assert.True(t, params.IsNull(), "params")
	})

	t.Run("yaml", func(t *testing.T) {
		r := parseOnMock(t, "parse.yaml", map[string]*llx.RawData{"path": path}, noFiles).(*mqlParseYaml)
		assert.True(t, r.GetContent().IsNull(), "content")
		params := r.GetParams()
		require.NoError(t, params.Error)
		assert.True(t, params.IsNull(), "params")
		docs := r.GetDocuments()
		require.NoError(t, docs.Error)
		assert.True(t, docs.IsNull(), "documents")
	})

	t.Run("plist", func(t *testing.T) {
		r := parseOnMock(t, "parse.plist", map[string]*llx.RawData{"path": path}, noFiles).(*mqlParsePlist)
		assert.True(t, r.GetContent().IsNull(), "content")
		params := r.GetParams()
		require.NoError(t, params.Error)
		assert.True(t, params.IsNull(), "params")
	})
}

// Synthetic: an empty file that exists, and an explicit content argument, are
// still parsed and not null.
func TestParse_ExistingFileAndContentArgNotNull(t *testing.T) {
	const path = "/etc/empty.ini"
	files := map[string]*mock.MockFileData{
		path: {Path: path, StatData: mock.FileInfo{Mode: 0o644}, Content: ""},
	}

	t.Run("empty file", func(t *testing.T) {
		r := parseOnMock(t, "parse.ini", map[string]*llx.RawData{"path": llx.StringData(path)}, files).(*mqlParseIni)
		content := r.GetContent()
		require.NoError(t, content.Error)
		assert.False(t, content.IsNull())
		params := r.GetParams()
		require.NoError(t, params.Error)
		assert.False(t, params.IsNull())
		assert.Empty(t, params.Data)
	})

	t.Run("content argument", func(t *testing.T) {
		r := parseOnMock(t, "parse.yaml", map[string]*llx.RawData{"content": llx.StringData("key: value\n")}, nil).(*mqlParseYaml)
		params := r.GetParams()
		require.NoError(t, params.Error)
		assert.False(t, params.IsNull())
		assert.Equal(t, map[string]any{"key": "value"}, params.Data)
	})
}
