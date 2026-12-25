// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cat

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/kballard/go-shellquote"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

func NewFile(catfs *Fs, path string, useBase64encoding bool) *File {
	return &File{catfs: catfs, path: path, useBase64encoding: useBase64encoding}
}

// File is a file read through `cat` on the target. The first Read, ReadAt or
// Seek reads the whole file into memory; all later calls are served from that
// copy. Holding the content makes the file seekable, which decoders such as
// the binary plist one need: they read the header, seek back to the start and
// read again.
type File struct {
	catfs             *Fs
	content           *bytes.Reader
	data              []byte
	path              string
	useBase64encoding bool
	// limit is the most bytes read, 0 for all of the file
	limit int64
	// timeout bounds a read with a limit, 0 for none
	timeout time.Duration
	// serverTimeout runs the bounded read under the target's timeout command
	serverTimeout bool
}

// Bytes returns the content of the file, read on first use, without a copy. The
// caller must not change it.
func (f *File) Bytes() ([]byte, error) {
	if _, err := f.load(); err != nil {
		return nil, err
	}
	return f.data, nil
}

// load reads the file content on first use.
func (f *File) load() (*bytes.Reader, error) {
	if f.content != nil {
		return f.content, nil
	}
	data, err := f.readContent()
	if err != nil {
		return nil, err
	}
	f.data = data
	f.content = bytes.NewReader(data)
	return f.content, nil
}

func (f *File) readContent() ([]byte, error) {
	if f.limit <= 0 || f.timeout <= 0 {
		return f.runRead(context.Background())
	}
	type result struct {
		data []byte
		err  error
	}
	start := time.Now()
	// The deadline reaches a runner that takes a context, which ends the
	// command on the target. A runner without one cannot be stopped: the wait
	// below still returns on time and the command is left to finish.
	ctx, cancel := context.WithTimeout(shared.WithRunOnlyCancel(context.Background()), f.timeout)
	defer cancel()
	ch := make(chan result, 1)
	go func() {
		data, err := f.runRead(ctx)
		ch <- result{data, err}
	}()
	select {
	case r := <-ch:
		if errors.Is(r.err, context.DeadlineExceeded) || errors.Is(r.err, context.Canceled) {
			// a runner that takes the deadline answers before the wait ends
			return nil, f.timedOut()
		}
		log.Debug().Str("path", f.path).Int("bytes", len(r.data)).Dur("duration", time.Since(start)).Msg("limited read")
		return r.data, r.err
	case <-ctx.Done():
		return nil, f.timedOut()
	}
}

func (f *File) timedOut() error {
	log.Warn().Str("path", f.path).Dur("timeout", f.timeout).Msg("limited read timed out")
	return &os.PathError{Op: "read", Path: f.path, Err: os.ErrDeadlineExceeded}
}

func (f *File) runRead(ctx context.Context) ([]byte, error) {
	// we need shellquote to escape filenames with spaces
	catCmd := shellquote.Join("cat", argPath(f.path))
	if f.limit > 0 {
		// a regular file only, and no more than the limit of it
		p := shellquote.Join(argPath(f.path))
		head := []string{"head", "-c", strconv.FormatInt(f.limit, 10)}
		if f.serverTimeout {
			// A backstop that ends the read on the target when it hangs,
			// whatever became of the connection that started it. It must
			// last longer than the deadline on this side, so that this side
			// answers first: in the base64 pipeline the exit status is
			// base64's, and a read that timeout cut short would look
			// complete. One second more than the rounded deadline keeps the
			// order also where the two are nearly equal.
			secs := strconv.FormatInt(int64(math.Ceil(f.timeout.Seconds()))+1, 10)
			head = append([]string{"timeout", secs}, head...)
		}
		// Without a pipe the command replaces the shell (exec), so that a
		// signal the connection sends reaches it: sudo passes it to the shell
		// it started. With base64 the command is in a pipeline and stays a
		// child of the shell.
		exec := ""
		if !f.useBase64encoding {
			exec = "exec "
		}
		catCmd = "test -f " + p + " && " + exec + shellquote.Join(head...) + " " + p
	}
	if f.useBase64encoding {
		catCmd = catCmd + " | base64"
	}

	cmd, err := shared.RunCommandContext(ctx, f.catfs.commandRunner, catCmd)
	if err != nil {
		return nil, err
	}

	// the output buffer of a command already holds the bytes: they are used in
	// place, not copied by a read into a second buffer that grows by doubling
	var data []byte
	if b, ok := cmd.Stdout.(interface{ Bytes() []byte }); ok {
		data = b.Bytes()
	} else if data, err = io.ReadAll(cmd.Stdout); err != nil {
		return nil, err
	}

	// A file cat cannot read (permission denied for a scan that is not root,
	// an I/O error from /proc) read as an empty file. In the base64 pipeline
	// the exit status is base64's, so cat's own complaint on stderr is what
	// tells.
	if f.serverTimeout && !f.useBase64encoding && cmd.ExitStatus == 124 {
		// timeout ended the read; in a pipeline the status is base64's
		return nil, f.timedOut()
	}
	var stderr []byte
	if cmd.Stderr != nil {
		stderr, _ = io.ReadAll(cmd.Stderr)
	}
	if cmd.ExitStatus != 0 || catFailed(stderr) {
		return nil, readError(f.path, string(stderr))
	}

	if f.useBase64encoding {
		// decoded straight into a buffer of the size of the result, without a
		// string copy of the text first; the decoder skips the line breaks that
		// base64 prints every 76 characters
		decoded := make([]byte, base64.StdEncoding.DecodedLen(len(data)))
		n, err := base64.StdEncoding.Decode(decoded, data)
		if err != nil {
			return nil, errors.Wrap(err, "could not decode base64 data stream")
		}
		data = decoded[:n]
	}

	return data, nil
}

// catFailed reports whether cat printed an error of its own.
func catFailed(stderr []byte) bool {
	for _, line := range strings.Split(string(stderr), "\n") {
		if strings.HasPrefix(line, "cat: ") || strings.HasPrefix(line, "head: ") {
			return true
		}
	}
	return false
}

// readError turns what a failed read printed into an error that says why,
// matching the standard errors a local read returns.
func readError(path string, stderr string) error {
	msg := strings.TrimSpace(stderr)
	// "cat: <path>: Input/output error" names the path the error already does
	msg = strings.TrimPrefix(msg, "cat: "+path+": ")
	switch {
	case strings.Contains(msg, "Permission denied"), strings.Contains(msg, "Access to the path"):
		return &os.PathError{Op: "read", Path: path, Err: os.ErrPermission}
	case strings.Contains(msg, "No such file or directory"):
		return &os.PathError{Op: "read", Path: path, Err: os.ErrNotExist}
	case msg == "":
		return &os.PathError{Op: "read", Path: path, Err: errors.New("could not read file")}
	}
	return &os.PathError{Op: "read", Path: path, Err: errors.New(msg)}
}

func (f *File) Close() error {
	return nil
}

func (f *File) Name() string {
	return f.path
}

func (f *File) Stat() (os.FileInfo, error) {
	return f.catfs.Stat(f.path)
}

func (f *File) Sync() error {
	return nil
}

func (f *File) Truncate(size int64) error {
	return nil
}

func (f *File) Read(b []byte) (n int, err error) {
	content, err := f.load()
	if err != nil {
		return 0, err
	}
	return content.Read(b)
}

func (f *File) ReadAt(b []byte, off int64) (n int, err error) {
	content, err := f.load()
	if err != nil {
		return 0, err
	}
	return content.ReadAt(b, off)
}

func (f *File) Readdir(count int) (res []os.FileInfo, err error) {
	names, err := f.Readdirnames(count)
	if err != nil {
		return nil, err
	}

	// One command stats the whole directory where the target's stat allows
	// it. Stat'ing each entry with its own command cost a round trip per
	// entry: over docker exec a walk of / took minutes.
	var batch map[string]os.FileInfo
	if ds, ok := f.catfs.statter.(dirStatter); ok {
		var relative []string
		for _, name := range names {
			if !filepath.IsAbs(name) {
				relative = append(relative, name)
			}
		}
		batch, _ = ds.StatDir(f.path, relative)
	}

	res = []os.FileInfo{}
	for _, name := range names {
		if fi, ok := batch[name]; ok {
			res = append(res, fi)
			continue
		}
		var statPath string
		if filepath.IsAbs(name) {
			statPath = name
		} else {
			statPath = filepath.Join(f.path, name)
		}
		// A directory listing includes dangling symlinks, as os.File.Readdir does.
		fi, err := f.catfs.Lstat(statPath)
		if err != nil {
			// An entry can vanish between the listing and the stat (a process
			// leaving /proc, a rotated log), and a name containing a newline
			// arrives split across lines. Skip it like os.File.Readdir does for
			// vanished entries, instead of dropping the whole directory.
			log.Debug().Err(err).Str("path", statPath).Msg("cat> skip directory entry that cannot be stat'ed")
			continue
		}
		res = append(res, fi)
	}

	return res, nil
}

// dirStatter stats the entries of a directory in one go.
type dirStatter interface {
	StatDir(dir string, names []string) (map[string]os.FileInfo, bool)
}

func (f *File) Readdirnames(n int) (names []string, err error) {
	// TODO: input n is ignored

	cmd, err := f.catfs.commandRunner.RunCommand(listDirCommand(f.path))
	if err != nil {
		return nil, err
	}

	// the output buffer of a command already holds the bytes: they are used in
	// place, not copied by a read into a second buffer that grows by doubling
	var data []byte
	if b, ok := cmd.Stdout.(interface{ Bytes() []byte }); ok {
		data = b.Bytes()
	} else if data, err = io.ReadAll(cmd.Stdout); err != nil {
		return nil, err
	}

	names = parseDirListing(data)
	if cmd.ExitStatus != 0 && len(names) == 0 {
		var stderr []byte
		if cmd.Stderr != nil {
			stderr, _ = io.ReadAll(cmd.Stderr)
		}
		err = listDirError(f.path, string(stderr))
		if errors.Is(err, os.ErrPermission) && !plugin.StructuredErrors() {
			return []string{}, nil
		}
		return nil, err
	}

	return names, nil
}

// listDirCommand builds the command that lists the entries of a directory,
// one per line. -A includes dotfiles (but not . and ..), which plain ls
// hides. The path is quoted so it survives as a single argument.
func listDirCommand(path string) string {
	return shellquote.Join("ls", "-1A", argPath(path))
}

// argPath keeps a path that starts with a dash from being parsed as an
// option. "./" is used instead of "--" because the same commands also run
// through PowerShell on WinRM connections.
func argPath(path string) string {
	if strings.HasPrefix(path, "-") {
		return "./" + path
	}
	return path
}

// parseDirListing splits the output of listDirCommand into entry names. Only
// line breaks separate entries: a name may start or end with a space.
func parseDirListing(data []byte) []string {
	lines := strings.Split(string(data), "\n")
	names := []string{}
	for _, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if line == "" || line == "." || line == ".." {
			continue
		}
		names = append(names, line)
	}
	return names
}

// listDirError turns the stderr of a failed listing into an error that
// errors.Is recognizes as os.ErrNotExist or os.ErrPermission, matching
// what the sftp and local filesystems return.
func listDirError(path string, stderr string) error {
	msg := strings.TrimSpace(stderr)
	var cause error
	switch {
	case strings.Contains(msg, "No such file or directory"):
		cause = os.ErrNotExist
	case strings.Contains(msg, "Permission denied"):
		cause = os.ErrPermission
	default:
		if msg == "" {
			msg = "could not list directory"
		}
		cause = errors.New(msg)
	}
	return &os.PathError{Op: "readdir", Path: path, Err: cause}
}

func (f *File) Seek(offset int64, whence int) (int64, error) {
	content, err := f.load()
	if err != nil {
		return 0, err
	}
	return content.Seek(offset, whence)
}

func (f *File) Write(b []byte) (n int, err error) {
	return 0, errors.New("not implemented")
}

func (f *File) WriteAt(b []byte, off int64) (n int, err error) {
	return 0, errors.New("not implemented")
}

func (f *File) WriteString(s string) (ret int, err error) {
	return 0, errors.New("not implemented")
}
