// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package shellhistory

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func texts(cmds []Command) []string {
	res := []string{}
	for _, c := range cmds {
		res = append(res, c.Text)
	}
	return res
}

func fixture(t *testing.T, name string) []byte {
	data, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	return data
}

// Measured: debian:12, 2026-12-25. The same commands were entered on a terminal
// in every shell, and the files copied from the home directory. The expected
// texts are what was entered. Debian's bash 5.2 joins a "for" loop to one line,
// and fish leaves out a command that starts with a space.
var (
	entered = []string{
		"echo one", "echo 'first\nsecond'", "for i in 1 2; do\necho $i\ndone", "echo größe 日本",
		`echo back\\slash`, "#1700000000", "echo end\\\ntail", "  echo leading-space",
		"mysql -u root -pFixturePw1 shop", "export API_TOKEN=fixture-token-1", "exit",
	}
	first = time.Unix(1798177740, 0).UTC()
)

func TestParseZsh(t *testing.T) {
	got := ParseZsh(fixture(t, "debian12-zsh-ext"))
	assert.Equal(t, entered, texts(got))
	assert.Equal(t, first, got[0].Time)
	assert.Equal(t, first.Add(6*time.Second), got[len(got)-1].Time)

	got = ParseZsh(fixture(t, "debian12-zsh-plain"))
	assert.Equal(t, entered, texts(got))
	assert.True(t, got[0].Time.IsZero())

	// Synthetic: a command that only looks like an extended entry, and a file
	// that ends inside a command.
	assert.Equal(t, []string{": not;extended", "a\nb"}, texts(ParseZsh([]byte(": not;extended\na\\\nb\\"))))
}

func TestParseFish(t *testing.T) {
	got := ParseFish(fixture(t, "debian12-fish"))
	assert.Equal(t, []string{
		"echo one", "echo 'first\nsecond'", "for i in 1 2\necho $i\nend", "echo größe 日本",
		`echo back\\slash`, "#1700000000", "echo end\\\ntail",
		"mysql -u root -pFixturePw1 shop", "export API_TOKEN=fixture-token-1", "exit",
	}, texts(got))
	assert.Equal(t, first, got[0].Time)

	// Synthetic: the paths that fish lists for some commands.
	got = ParseFish([]byte("- cmd: git add main.go\n  when: 1700000000\n  paths:\n    - main.go\n- cmd: ls\n"))
	assert.Equal(t, []string{"git add main.go", "ls"}, texts(got))
	assert.True(t, got[1].Time.IsZero())
}

func TestParseKsh(t *testing.T) {
	assert.Equal(t, entered, texts(ParseKsh(fixture(t, "debian12-ksh93"))))
	// Synthetic: a command number marker, as ksh93 writes in long files, and a
	// shell that writes lines.
	assert.Equal(t, []string{"a", "b"}, texts(ParseKsh([]byte("\x81\x01a\n\x00\x00\x82\x00\x00\x02\x01\x00b\n\x00"))))
	assert.Equal(t, []string{"a", "b"}, texts(ParseKsh([]byte("a\nb\n"))))
}

func TestParseBash(t *testing.T) {
	got := ParseBash(fixture(t, "debian12-bash-time"))
	// bash reads the entered comment as a time too, and so loses it
	assert.Equal(t, []string{
		"echo one", "echo 'first\nsecond'", "for i in 1 2; do echo $i; done", "echo größe 日本",
		`echo back\\slash`, "echo endtail", "  echo leading-space",
		"mysql -u root -pFixturePw1 shop", "export API_TOKEN=fixture-token-1", "exit",
	}, texts(got))
	assert.Equal(t, first, got[0].Time)

	got = ParseBash(fixture(t, "debian12-bash-plain"))
	assert.Equal(t, []string{"echo one", "echo 'first", "second'"}, texts(got)[1:4])
	assert.True(t, got[1].Time.IsZero())

	// Synthetic: times turned on later. Only the next line belongs to a time,
	// as the file does not start with one.
	got = ParseBash([]byte("a\n#1700000000\nb\nc\n"))
	assert.Equal(t, []string{"a", "b", "c"}, texts(got))
	assert.Equal(t, time.Unix(1700000000, 0).UTC(), got[1].Time)
	assert.True(t, got[2].Time.IsZero())
}

func TestParseLinesAndTail(t *testing.T) {
	// Synthetic: blank lines, no final newline, and bytes that are not UTF-8.
	assert.Equal(t, []string{"a", "b\uFFFD"}, texts(ParseLines([]byte("a\n\n  \nb\xff"))))
	assert.Empty(t, ParseLines(nil))
	assert.Equal(t, "b\n", string(Tail([]byte("cut off\nb\n"))))
	assert.Empty(t, Tail([]byte("cut off")))
}
