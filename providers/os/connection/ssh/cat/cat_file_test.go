// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cat

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/kballard/go-shellquote"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"howett.net/plist"
)

func TestListDirCommand(t *testing.T) {
	tests := []struct {
		path string
		want []string
	}{
		// -A lists dotfiles; without it Claude Code's
		// backups/.claude.json.backup.* files are invisible
		{"/home/ubuntu/.claude/backups", []string{"ls", "-1A", "/home/ubuntu/.claude/backups"}},
		{"/srv/sp ace ü", []string{"ls", "-1A", "/srv/sp ace ü"}},
		{`/tmp/od'd $(x)`, []string{"ls", "-1A", `/tmp/od'd $(x)`}},
		// a leading dash must not be read as an option
		{"-rf", []string{"ls", "-1A", "./-rf"}},
	}
	for _, tc := range tests {
		args, err := shellquote.Split(listDirCommand(tc.path))
		require.NoError(t, err)
		assert.Equal(t, tc.want, args, tc.path)
	}
}

func TestParseDirListing(t *testing.T) {
	// `sudo ls -1A /home/ubuntu/.claude/backups` on Ubuntu 24.04
	out := ".claude.json.backup.1790911549739\n" +
		".claude.json.backup.1790911549764\n" +
		".claude.json.backup.1790913703114\n" +
		".claude.json.backup.1790913703572\n" +
		".claude.json.backup.notanumber\n"
	assert.Equal(t, []string{
		".claude.json.backup.1790911549739",
		".claude.json.backup.1790911549764",
		".claude.json.backup.1790913703114",
		".claude.json.backup.1790913703572",
		".claude.json.backup.notanumber",
	}, parseDirListing([]byte(out)))

	// spaces at either end of a name are part of the name, including on the
	// first and last line of the output
	out = " leading\nsp ace ü.txt\ntrailing \n"
	assert.Equal(t, []string{" leading", "sp ace ü.txt", "trailing "}, parseDirListing([]byte(out)))

	// . and .. never are entries, an empty directory has none
	assert.Equal(t, []string{".hidden"}, parseDirListing([]byte(".\n..\n.hidden\n")))
	assert.Empty(t, parseDirListing([]byte("")))
	assert.Empty(t, parseDirListing([]byte("\n")))

	// CRLF line endings
	assert.Equal(t, []string{"a", "b"}, parseDirListing([]byte("a\r\nb\r\n")))
}

func TestListDirError(t *testing.T) {
	// stderr of GNU coreutils 8.25 ls on Ubuntu 16.04
	err := listDirError("/nope", "ls: cannot access '/nope': No such file or directory\n")
	assert.True(t, errors.Is(err, os.ErrNotExist))
	assert.False(t, errors.Is(err, os.ErrPermission))

	err = listDirError("/root", "ls: cannot open directory '/root': Permission denied\n")
	assert.True(t, errors.Is(err, os.ErrPermission))
	assert.False(t, errors.Is(err, os.ErrNotExist))

	err = listDirError("/x", "ls: reading directory '/x': Input/output error\n")
	assert.False(t, errors.Is(err, os.ErrNotExist))
	assert.False(t, errors.Is(err, os.ErrPermission))
	assert.Contains(t, err.Error(), "Input/output error")
}

type fakeRun struct {
	stdout   string
	stderr   string
	exit     int
	commands []string
}

func (r *fakeRun) RunCommand(command string) (*shared.Command, error) {
	r.commands = append(r.commands, command)
	return &shared.Command{
		Command:    command,
		Stdout:     bytes.NewBufferString(r.stdout),
		Stderr:     bytes.NewBufferString(r.stderr),
		ExitStatus: r.exit,
	}, nil
}

type fakeStat struct {
	missing map[string]bool
}

func (s fakeStat) Stat(name string) (os.FileInfo, error) {
	if s.missing[name] {
		return nil, os.ErrNotExist
	}
	return &shared.FileInfo{FName: filepath.Base(name), FModTime: time.Unix(0, 0)}, nil
}

func TestReaddirSkipsEntryThatCannotBeStatted(t *testing.T) {
	run := &fakeRun{stdout: ".hidden\ngone\nkept\n"}
	fs := &Fs{commandRunner: run, statter: fakeStat{missing: map[string]bool{"/d/gone": true}}}

	infos, err := NewFile(fs, "/d", false).Readdir(-1)
	require.NoError(t, err)
	names := []string{}
	for _, fi := range infos {
		names = append(names, fi.Name())
	}
	assert.Equal(t, []string{".hidden", "kept"}, names)
}

// linkStat is a statter whose Stat follows links and whose Lstat does not.
type linkStat struct {
	dangling map[string]bool
}

func (s linkStat) Stat(name string) (os.FileInfo, error) {
	if s.dangling[name] {
		return nil, os.ErrNotExist
	}
	return s.Lstat(name)
}

func (s linkStat) Lstat(name string) (os.FileInfo, error) {
	return &shared.FileInfo{FName: filepath.Base(name), FMode: os.ModeSymlink | 0o777, FModTime: time.Unix(0, 0)}, nil
}

// A listing keeps a dangling symlink, as os.File.Readdir does: conf.d readers
// decide themselves to skip it.
func TestReaddirKeepsDanglingSymlink(t *testing.T) {
	run := &fakeRun{stdout: "50-default.conf\n99-sysctl.conf\n"}
	fs := &Fs{commandRunner: run, statter: linkStat{dangling: map[string]bool{"/d/99-sysctl.conf": true}}}

	infos, err := NewFile(fs, "/d", false).Readdir(-1)
	require.NoError(t, err)
	require.Len(t, infos, 2)
	assert.Equal(t, "99-sysctl.conf", infos[1].Name())
	assert.NotZero(t, infos[1].Mode()&os.ModeSymlink)
}

func TestReaddirnamesFailedListing(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })

	missing := &fakeRun{stderr: "ls: cannot access '/nope': No such file or directory\n", exit: 2}
	_, err := NewFile(&Fs{commandRunner: missing}, "/nope", false).Readdirnames(-1)
	assert.True(t, errors.Is(err, os.ErrNotExist))

	denied := &fakeRun{stderr: "ls: cannot open directory '/root': Permission denied\n", exit: 2}

	// v13 behavior: a refused listing reads as an empty directory
	plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
	names, err := NewFile(&Fs{commandRunner: denied}, "/root", false).Readdirnames(-1)
	require.NoError(t, err)
	assert.Empty(t, names)

	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	_, err = NewFile(&Fs{commandRunner: denied}, "/root", false).Readdirnames(-1)
	assert.True(t, errors.Is(err, os.ErrPermission))

	// a non-zero exit with output (GNU ls exits 1 on minor problems) keeps
	// the entries it listed
	partial := &fakeRun{stdout: "a\n", exit: 1}
	names, err = NewFile(&Fs{commandRunner: partial}, "/d", false).Readdirnames(-1)
	require.NoError(t, err)
	assert.Equal(t, []string{"a"}, names)
}

func TestReadContentQuotesPath(t *testing.T) {
	run := &fakeRun{stdout: "x"}
	f := NewFile(&Fs{commandRunner: run}, "-rf", false)
	_, err := f.readContent()
	require.NoError(t, err)
	args, err := shellquote.Split(run.commands[0])
	require.NoError(t, err)
	assert.Equal(t, []string{"cat", "./-rf"}, args)
}

func TestFileSeekAndReadAt(t *testing.T) {
	run := &fakeRun{stdout: "0123456789"}
	f := NewFile(&Fs{commandRunner: run}, "/f", false)

	// Seek before any Read loads the content, so SeekEnd knows the size
	pos, err := f.Seek(-3, io.SeekEnd)
	require.NoError(t, err)
	assert.Equal(t, int64(7), pos)
	rest, err := io.ReadAll(f)
	require.NoError(t, err)
	assert.Equal(t, "789", string(rest))

	pos, err = f.Seek(0, io.SeekStart)
	require.NoError(t, err)
	assert.Equal(t, int64(0), pos)
	head := make([]byte, 4)
	_, err = io.ReadFull(f, head)
	require.NoError(t, err)
	assert.Equal(t, "0123", string(head))

	pos, err = f.Seek(2, io.SeekCurrent)
	require.NoError(t, err)
	assert.Equal(t, int64(6), pos)

	at := make([]byte, 3)
	n, err := f.ReadAt(at, 2)
	require.NoError(t, err)
	assert.Equal(t, 3, n)
	assert.Equal(t, "234", string(at))

	// ReadAt past the end reports EOF, like os.File
	n, err = f.ReadAt(at, 9)
	assert.Equal(t, 1, n)
	assert.ErrorIs(t, err, io.EOF)

	_, err = f.Seek(-1, io.SeekStart)
	assert.Error(t, err)

	// the file is read from the target once
	assert.Len(t, run.commands, 1)
}

func TestFileReadAtFailedRead(t *testing.T) {
	f := NewFile(&Fs{commandRunner: failingRun{}}, "/f", false)
	_, err := f.ReadAt(make([]byte, 1), 0)
	assert.Error(t, err)
	_, err = f.Seek(0, io.SeekStart)
	assert.Error(t, err)
}

type failingRun struct{}

func (failingRun) RunCommand(command string) (*shared.Command, error) {
	return nil, errors.New("connection lost")
}

// The binary plist decoder reads the header, seeks back to the start and reads
// the file again. Without Seek it saw the file from offset 6 and failed with
// "incomprehensible magic", which is what macOS user preference files read
// over SSH with sudo ran into.
func TestFileDecodesBinaryPlist(t *testing.T) {
	want := map[string]any{"home-sharing-enabled": uint64(0), "public-sharing-enabled": uint64(1)}
	bin, err := plist.Marshal(want, plist.BinaryFormat)
	require.NoError(t, err)
	require.True(t, bytes.HasPrefix(bin, []byte("bplist00")))

	for _, useBase64 := range []bool{false, true} {
		stdout := string(bin)
		if useBase64 {
			// macOS base64 prints the whole stream on one line plus a newline
			stdout = base64.StdEncoding.EncodeToString(bin) + "\n"
		}
		run := &fakeRun{stdout: stdout}
		f := NewFile(&Fs{commandRunner: run}, "/Users/admin/Library/Preferences/com.apple.amp.mediasharingd.plist", useBase64)

		var got map[string]any
		require.NoError(t, plist.NewDecoder(f).Decode(&got), "base64=%v", useBase64)
		assert.Equal(t, want, got, "base64=%v", useBase64)
	}
}

// batchStat stats a directory in one go, leaving out what it could not stat.
type batchStat struct {
	fakeStat
	batch map[string]os.FileInfo
	calls int
}

func (s *batchStat) StatDir(dir string, names []string) (map[string]os.FileInfo, bool) {
	s.calls++
	return s.batch, true
}

// Readdir stats the directory with one command where the statter can, and
// stats what the batch left out one by one.
func TestReaddirStatsTheDirectoryInOneGo(t *testing.T) {
	run := &fakeRun{stdout: "kept\nlate\ngone\n"}
	st := &batchStat{
		missing: map[string]bool{"/d/gone": true},
		batch:   map[string]os.FileInfo{"kept": &shared.FileInfo{FName: "kept", FSize: 7}},
	}
	infos, err := NewFile(&Fs{commandRunner: run, statter: st}, "/d", false).Readdir(-1)
	require.NoError(t, err)
	require.Len(t, infos, 2)
	assert.Equal(t, int64(7), infos[0].Size(), "from the batch")
	assert.Equal(t, "late", infos[1].Name(), "stat'ed on its own")
	assert.Equal(t, 1, st.calls)
}

// A file cat cannot read used to read as an empty file: a scan that is not
// root got "" for /etc/shadow, and an unset /proc/sys stable_secret (EIO)
// read as an empty parameter. In the base64 pipeline cat's status is lost,
// so its complaint on stderr is what tells.
func TestFileReadFailure(t *testing.T) {
	run := &fakeRun{stderr: "cat: /etc/shadow: Permission denied\n", exit: 1}
	_, err := io.ReadAll(NewFile(&Fs{commandRunner: run}, "/etc/shadow", false))
	require.Error(t, err)
	assert.True(t, errors.Is(err, os.ErrPermission))

	run = &fakeRun{stderr: "cat: /proc/sys/net/ipv6/conf/all/stable_secret: Input/output error\n"}
	_, err = io.ReadAll(NewFile(&Fs{commandRunner: run}, "/proc/sys/net/ipv6/conf/all/stable_secret", true))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Input/output error")
	assert.False(t, errors.Is(err, os.ErrNotExist))

	// what sudo prints about itself does not fail the read
	run = &fakeRun{stdout: base64.StdEncoding.EncodeToString([]byte("root:*:20000::::::\n")) + "\n", stderr: "sudo: unable to resolve host mql: Name or service not known\n"}
	data, err := io.ReadAll(NewFile(&Fs{commandRunner: run}, "/etc/shadow", true))
	require.NoError(t, err)
	assert.Equal(t, "root:*:20000::::::\n", string(data))
}

// outputRun answers with the output buffer of a real command (the one the
// transports use), holding base64 text with the line breaks base64 prints.
type outputRun struct{ cmd *shared.Command }

func newOutputRun(t *testing.T, text []byte) outputRun {
	out, err := shared.NewCommandOutput(nil)
	require.NoError(t, err)
	_, _ = out.Stdout.Write(text)
	return outputRun{&shared.Command{Stdout: out.Stdout, Stderr: out.Stderr}}
}

func (r outputRun) RunCommand(command string) (*shared.Command, error) { return r.cmd, nil }

func wrapBase64(raw []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(raw)
	var b bytes.Buffer
	for len(enc) > 76 {
		b.WriteString(enc[:76])
		b.WriteByte('\n')
		enc = enc[76:]
	}
	b.WriteString(enc)
	b.WriteByte('\n')
	return b.Bytes()
}

func TestAReadOf30MiBThroughBase64KeepsTheHeapSmall(t *testing.T) {
	raw := make([]byte, 30<<20)
	for i := range raw {
		raw[i] = byte(i * 7)
	}
	text := wrapBase64(raw)
	fs := &Fs{commandRunner: newOutputRun(t, text), statter: fakeStat{}}
	f := NewFile(fs, "/a.jar", true)
	f.limit = int64(len(raw)) + 1

	var base, peak uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	base = m.HeapAlloc
	go func() {
		defer close(done)
		var s runtime.MemStats
		for {
			select {
			case <-stop:
				return
			default:
				runtime.ReadMemStats(&s)
				peak = max(peak, s.HeapAlloc)
			}
		}
	}()
	got, err := f.Bytes()
	close(stop)
	<-done
	require.NoError(t, err)
	require.True(t, bytes.Equal(raw, got), "the content, the line breaks of base64 skipped")
	extra := int64(peak) - int64(base)
	t.Logf("30 MiB read: peak %d MiB above the held output (%d MiB)", extra>>20, len(text)>>20)
	// the decoded copy (30 MiB) and nothing else of the size of the file; the
	// copy through a string and a growing ReadAll took 100 MiB more
	assert.Less(t, extra, int64(45<<20))
}

func TestBase64OfAHeadCutDecodes(t *testing.T) {
	// head -c cuts the file, base64 then encodes the cut: padding at the end
	for _, n := range []int{0, 1, 2, 3, 100, 4097} {
		raw := bytes.Repeat([]byte{0xAB}, n)
		fs := &Fs{commandRunner: newOutputRun(t, wrapBase64(raw)), statter: fakeStat{}}
		got, err := NewFile(fs, "/a", true).Bytes()
		require.NoError(t, err, n)
		assert.Equal(t, len(raw), len(got), n)
	}
}

func TestBase64OutputThatIsNotBase64IsRefused(t *testing.T) {
	good := wrapBase64([]byte("some bytes of a jar"))
	for name, text := range map[string][]byte{
		"corrupt":                      []byte("!!!! not base64 ????\n"),
		"a banner line before it":      append([]byte("Warning: Permanently added 'host' (ED25519) to the list of known hosts.\n"), good...),
		"a motd that looks like text":  append([]byte("Last login: Mon Dec 22 12:00:00 2026 from 10.0.0.1\n"), good...),
		"cut in the middle of a group": good[:len(good)-3],
	} {
		t.Run(name, func(t *testing.T) {
			fs := &Fs{commandRunner: newOutputRun(t, text), statter: fakeStat{}}
			got, err := NewFile(fs, "/a.jar", true).Bytes()
			assert.Error(t, err)
			assert.Empty(t, got)
		})
	}
	// and the good text decodes
	fs := &Fs{commandRunner: newOutputRun(t, good), statter: fakeStat{}}
	got, err := NewFile(fs, "/a.jar", true).Bytes()
	require.NoError(t, err)
	assert.Equal(t, "some bytes of a jar", string(got))
}
