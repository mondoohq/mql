// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/processes"
)

// fileReadingProcessManager is a process manager that also reads open files
// and memory maps, and counts how often it reads the open files.
type fileReadingProcessManager struct {
	countingProcessManager
	openFiles     map[int64]plugin.TValue[[]processes.OpenFile]
	openFilesErr  error
	openFileReads atomic.Int64
	maps          map[int64][]processes.MemoryRegion
	mapsErr       map[int64]error
	sharesMountNs map[int64]bool
}

func (m *fileReadingProcessManager) OpenFiles() (map[int64]plugin.TValue[[]processes.OpenFile], error) {
	m.openFileReads.Add(1)
	return m.openFiles, m.openFilesErr
}

func (m *fileReadingProcessManager) MemoryMap(pid int64) ([]processes.MemoryRegion, error) {
	return m.maps[pid], m.mapsErr[pid]
}

func (m *fileReadingProcessManager) SharesMountNamespace(pid int64) (bool, error) {
	return m.sharesMountNs[pid], nil
}

func newFileReadingRuntime(t *testing.T, pm processes.OSProcessManager) *plugin.Runtime {
	t.Helper()
	// the counting runtime only needs a manager to hand out
	rt := newCountingProcessRuntime(t, &countingProcessManager{})
	orig := resolveProcessManager
	resolveProcessManager = func(_ shared.Connection) (processes.OSProcessManager, error) { return pm, nil }
	t.Cleanup(func() { resolveProcessManager = orig })
	return rt
}

func newProcessResource(t *testing.T, rt *plugin.Runtime, pid int64) *mqlProcess {
	t.Helper()
	res, err := CreateResource(rt, "process", map[string]*llx.RawData{
		"pid":        llx.IntData(pid),
		"executable": llx.StringData("p"),
		"command":    llx.StringData("p"),
		"state":      llx.StringData("S"),
	})
	require.NoError(t, err)
	return res.(*mqlProcess)
}

// openFileRows reduces open files to "fd type path deleted".
func openFileRows(t *testing.T, list []any) []string {
	t.Helper()
	res := []string{}
	for _, x := range list {
		f := x.(*mqlProcessOpenFile)
		row := strconv.FormatInt(f.Fd.Data, 10) + " " + f.Type.Data + " " + f.Path.Data
		if f.Deleted.Data {
			row += " deleted"
		}
		res = append(res, row)
	}
	return res
}

func TestProcessOpenFiles(t *testing.T) {
	pm := &fileReadingProcessManager{
		openFiles: map[int64]plugin.TValue[[]processes.OpenFile]{
			// Measured: the fd links of the python 3.13 process in
			// processes/testdata/openfiles/python3.13-holder.dump.
			10493: {Data: []processes.OpenFile{
				{FD: 3, Target: "/memfd:payload (deleted)"},
				{FD: 5, Target: "/var/tmp/pr3-deleted.txt (deleted)"},
				{FD: 8, Target: "pipe:[14864]"},
				{FD: 10, Target: "socket:[14865]"},
				{FD: 11, Target: "/etc"},
			}, State: plugin.StateIsSet},
			// Synthetic: a second process with an fd of the same number, so
			// the two must not share a cache entry.
			20: {Data: []processes.OpenFile{{FD: 3, Target: "/var/log/app.log"}}, State: plugin.StateIsSet},
			// Synthetic: a process whose descriptors were refused.
			30: {Error: llx.Forbidden(errors.New("cannot read the open files of process 30")), State: plugin.StateIsSet},
		},
		mapsErr:       map[int64]error{50: llx.NotFound(errors.New("process 50 no longer exists"))},
		sharesMountNs: map[int64]bool{10493: true, 20: false},
	}
	rt := newFileReadingRuntime(t, pm)

	p := newProcessResource(t, rt, 10493)
	files := p.GetOpenFiles()
	require.NoError(t, files.Error)
	assert.Equal(t, []string{
		"3 memfd /memfd:payload",
		"5 file /var/tmp/pr3-deleted.txt deleted",
		"8 pipe pipe:[14864]",
		"10 socket socket:[14865]",
		"11 file /etc",
	}, openFileRows(t, files.Data))

	other := newProcessResource(t, rt, 20)
	otherFiles := other.GetOpenFiles()
	require.NoError(t, otherFiles.Error)
	assert.Equal(t, []string{"3 file /var/log/app.log"}, openFileRows(t, otherFiles.Data))
	assert.Equal(t, int64(1), pm.openFileReads.Load(), "the open files of all processes are read once")

	// file: only for a file that still exists, seen from the scan's
	// filesystem
	etc := files.Data[4].(*mqlProcessOpenFile).GetFile()
	require.NoError(t, etc.Error)
	require.NotNil(t, etc.Data)
	assert.Equal(t, "/etc", etc.Data.Path.Data)
	for i := range 4 {
		f := files.Data[i].(*mqlProcessOpenFile).GetFile()
		require.NoError(t, f.Error)
		assert.Nil(t, f.Data, openFileRows(t, files.Data)[i])
	}
	inContainer := otherFiles.Data[0].(*mqlProcessOpenFile).GetFile()
	require.NoError(t, inContainer.Error)
	assert.Nil(t, inContainer.Data, "a process in another mount namespace has no file on the scanned host")

	refused := newProcessResource(t, rt, 30).GetOpenFiles()
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(refused.Error))

	// Synthetic: started after the open files were read, so nothing is known
	missing := newProcessResource(t, rt, 40).GetOpenFiles()
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_FOUND, llx.KindOf(missing.Error))

	// Synthetic: exited after it was listed
	exited := newProcessResource(t, rt, 50).GetOpenFiles()
	require.NoError(t, exited.Error)
	assert.False(t, exited.IsNull())
	assert.Empty(t, exited.Data)
}

func TestProcessMemoryRegions(t *testing.T) {
	pm := &fileReadingProcessManager{
		// Measured: three regions of BusyBox sleep in
		// processes/testdata/openfiles/alpine3.20-sleep.maps, and the
		// memfd region of the python 3.13 process.
		maps: map[int64][]processes.MemoryRegion{7: {
			{Address: "562727cf0000-562727d8a000", Size: 0x9a000, Permissions: "r-xp", Offset: 0x6000, Device: "00:2a", Inode: 1311516, Path: "/bin/busybox"},
			{Address: "562759bb7000-562759bb8000", Size: 0x1000, Permissions: "rw-p", Device: "00:00", Path: "[heap]"},
			{Address: "7f744d528000-7f744d52b000", Size: 0x3000, Permissions: "rw-p", Device: "00:00"},
			{Address: "7fddc061a000-7fddc061b000", Size: 0x1000, Permissions: "r-xs", Device: "00:01", Inode: 2070, Path: "/memfd:payload (deleted)"},
		}},
		mapsErr: map[int64]error{
			8: llx.Forbidden(errors.New("cannot read the memory map of process 8")),
			9: llx.NotFound(errors.New("process 9 no longer exists")),
		},
		sharesMountNs: map[int64]bool{7: true},
	}
	rt := newFileReadingRuntime(t, pm)

	regions := newProcessResource(t, rt, 7).GetMemoryRegions()
	require.NoError(t, regions.Error)
	require.Len(t, regions.Data, 4)

	exe := regions.Data[0].(*mqlProcessMemoryRegion)
	assert.Equal(t, "562727cf0000-562727d8a000", exe.Address.Data)
	assert.Equal(t, int64(0x9a000), exe.SizeBytes.Data)
	assert.Equal(t, int64(0x6000), exe.Offset.Data)
	assert.Equal(t, int64(1311516), exe.Inode.Data)
	exeFile := exe.GetFile()
	require.NoError(t, exeFile.Error)
	require.NotNil(t, exeFile.Data)
	assert.Equal(t, "/bin/busybox", exeFile.Data.Path.Data)

	memfd := regions.Data[3].(*mqlProcessMemoryRegion)
	assert.Equal(t, "/memfd:payload", memfd.Path.Data)
	assert.Equal(t, "memfd", memfd.Type.Data)
	assert.False(t, memfd.Deleted.Data)

	// the heap, anonymous memory and the memfd map no file
	for i := 1; i < 4; i++ {
		f := regions.Data[i].(*mqlProcessMemoryRegion).GetFile()
		require.NoError(t, f.Error)
		assert.Nil(t, f.Data, i)
	}

	// Synthetic: exited after it was listed
	exited := newProcessResource(t, rt, 9).GetMemoryRegions()
	require.NoError(t, exited.Error)
	assert.False(t, exited.IsNull())
	assert.Empty(t, exited.Data)

	refused := newProcessResource(t, rt, 8).GetMemoryRegions()
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(refused.Error))
}

// Synthetic: a process manager that cannot read open files (Windows) leaves
// both fields null.
func TestProcessFilesNullWithoutReader(t *testing.T) {
	rt := newCountingProcessRuntime(t, &countingProcessManager{})
	p := newProcessResource(t, rt, 1)

	files := p.GetOpenFiles()
	require.NoError(t, files.Error)
	assert.True(t, files.IsNull())
	regions := p.GetMemoryRegions()
	require.NoError(t, regions.Error)
	assert.True(t, regions.IsNull())
}
