// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/shellhistory"
)

const (
	// maxShellHistoryBytes bounds how much of the end of a history file is read.
	maxShellHistoryBytes = 32 << 20
	// maxShellCommands bounds the commands per user.
	maxShellCommands = 10000
)

func (u *mqlUser) shellHistory() (*mqlShellHistory, error) {
	conn, ok := u.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil, llx.NotApplicable(errors.New("shell history needs a connection to an operating system"))
	}
	if pf := conn.Asset().Platform; pf != nil && pf.IsFamily("windows") {
		return nil, llx.NotApplicable(errors.New("shell history is not supported on windows"))
	}
	if u.Home.Error != nil {
		return nil, u.Home.Error
	}
	o, err := CreateResource(u.MqlRuntime, "shellHistory", map[string]*llx.RawData{
		"__id": llx.StringData("shellHistory/" + u.MqlID() + "/" + u.Home.Data),
	})
	if err != nil {
		return nil, err
	}
	res := o.(*mqlShellHistory)
	res.home = u.Home.Data
	return res, nil
}

type shellCommandRecord struct {
	shellhistory.Command
	shell string
}

type mqlShellHistoryInternal struct {
	home string

	once     sync.Once
	commands []shellCommandRecord
	paths    []string
	cut      bool
	err      error
}

// read collects the commands of all history files of the user. Their text is
// not masked yet.
func (h *mqlShellHistory) read() error {
	h.once.Do(func() {
		if h.home == "" {
			return
		}
		fs := h.MqlRuntime.Connection.(shared.Connection).FileSystem()
		for _, src := range shellhistory.Sources {
			p := path.Join(h.home, src.Path)
			data, cut, found, err := readHistoryFile(fs, p)
			if err != nil {
				h.commands, h.paths, h.err = nil, nil, err
				return
			}
			if !found {
				continue
			}
			h.paths = append(h.paths, p)
			h.cut = h.cut || cut
			for _, c := range src.Parse(data) {
				h.commands = append(h.commands, shellCommandRecord{Command: c, shell: src.Shell})
			}
		}
		// A file has the newest command last. Without times the files cannot be
		// ordered against each other, so keep their order.
		if over := len(h.commands) - maxShellCommands; over > 0 {
			h.commands, h.cut = h.commands[over:], true
		}
	})
	return h.err
}

// readHistoryFile returns the end of a history file. Only a regular file is
// read: linking the history to /dev/null is a common way to turn it off, and a
// pipe would block.
func readHistoryFile(fs afero.Fs, p string) (data []byte, cut, found bool, err error) {
	info, err := fs.Stat(p)
	if err != nil {
		if isAbsentPath(err) {
			return nil, false, false, nil
		}
		return nil, false, false, historyError(p, err)
	}
	if !info.Mode().IsRegular() {
		return nil, false, false, nil
	}
	f, err := fs.Open(p)
	if err != nil {
		if isAbsentPath(err) {
			return nil, false, false, nil
		}
		return nil, false, false, historyError(p, err)
	}
	defer f.Close()

	if skip := info.Size() - maxShellHistoryBytes; skip > 0 {
		cut = true
		if _, err := f.Seek(skip, io.SeekStart); err != nil {
			// not every connection can seek
			if _, err := io.CopyN(io.Discard, f, skip); err != nil {
				return nil, false, false, historyError(p, err)
			}
		}
	}
	data, err = io.ReadAll(io.LimitReader(f, maxShellHistoryBytes))
	if err != nil {
		return nil, false, false, historyError(p, err)
	}
	if cut {
		data = shellhistory.Tail(data)
	}
	return data, cut, true, nil
}

func historyError(p string, err error) error {
	return classifyFsError(fmt.Errorf("cannot read the shell history %s: %w", p, err))
}

func (h *mqlShellHistory) list() ([]any, error) {
	if err := h.read(); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(h.commands))
	for i, c := range h.commands {
		// the only place where the text leaves this file
		text, masked := redactCommandLine(c.Text)
		executedAt := llx.NilData
		if !c.Time.IsZero() {
			executedAt = llx.TimeData(c.Time)
		}
		o, err := CreateResource(h.MqlRuntime, "shellCommand", map[string]*llx.RawData{
			"__id":           llx.StringData(h.MqlID() + "/" + strconv.Itoa(i)),
			"command":        llx.StringData(text),
			"possibleSecret": llx.BoolData(masked),
			"executedAt":     executedAt,
			"shell":          llx.StringData(c.shell),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, o)
	}
	return res, nil
}

func (h *mqlShellHistory) truncated() (bool, error) {
	err := h.read()
	return h.cut, err
}

func (h *mqlShellHistory) files() ([]any, error) {
	if err := h.read(); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(h.paths))
	for _, p := range h.paths {
		f, err := NewResource(h.MqlRuntime, "file", map[string]*llx.RawData{"path": llx.StringData(p)})
		if err != nil {
			return nil, err
		}
		res = append(res, f)
	}
	return res, nil
}
