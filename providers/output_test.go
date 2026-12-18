// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

type capturedLine struct {
	p    ProviderProcess
	line string
}

// captureOutput installs a ProviderOutputFunc that records every line and
// keeps for the terminal those not starting with DBG.
func captureOutput(t *testing.T) func() []capturedLine {
	t.Helper()
	var mu sync.Mutex
	var got []capturedLine
	SetProviderOutput(func(p ProviderProcess, line []byte) bool {
		mu.Lock()
		got = append(got, capturedLine{p, string(line)})
		mu.Unlock()
		return !strings.HasPrefix(string(line), "DBG")
	})
	t.Cleanup(func() { SetProviderOutput(nil) })
	return func() []capturedLine {
		mu.Lock()
		defer mu.Unlock()
		return append([]capturedLine(nil), got...)
	}
}

func osTestProvider() *Provider {
	return &Provider{Provider: &plugin.Provider{Name: "os", ID: "go.mondoo.com/mql/providers/os", Version: "14.0.0"}}
}

func TestProviderOutputSplitsLinesAndNamesTheProcess(t *testing.T) {
	lines := captureOutput(t)
	var term bytes.Buffer
	cmd := &exec.Cmd{Process: &os.Process{Pid: 4242}}
	w := newProviderOutputWriter(&term, osTestProvider(), cmd)

	// go-plugin writes a line and its newline in two calls.
	for _, p := range []string{"DBG local> run command", "\n", "WRN half", " a line\r\n", "a\nb\n"} {
		n, err := w.Write([]byte(p))
		require.NoError(t, err)
		assert.Equal(t, len(p), n)
	}

	got := lines()
	require.Len(t, got, 4)
	assert.Equal(t, "DBG local> run command", got[0].line)
	assert.Equal(t, "WRN half a line", got[1].line)
	assert.Equal(t, "a", got[2].line)
	assert.Equal(t, "b", got[3].line)
	assert.Equal(t, ProviderProcess{Name: "os", ID: "go.mondoo.com/mql/providers/os", Version: "14.0.0", Pid: 4242}, got[0].p)
	// The terminal gets the lines kept for it, with their own line endings.
	assert.Equal(t, "WRN half a line\r\na\nb\n", term.String())
}

func TestProviderOutputWithoutAReceiverOnlyPassesThrough(t *testing.T) {
	SetProviderOutput(nil)
	var term bytes.Buffer
	w := newProviderOutputWriter(&term, osTestProvider(), nil)
	_, _ = w.Write([]byte("partial"))
	lines := captureOutput(t)
	_, _ = w.Write([]byte(" line\n"))
	// The part written before the receiver was set is not passed on as a
	// line of its own.
	got := lines()
	require.Len(t, got, 1)
	assert.Equal(t, " line", got[0].line)
	assert.Equal(t, 0, got[0].p.Pid)
	assert.Equal(t, "partial line\n", term.String())
}

func TestProviderOutputReleasesAHeldLineWhenTheReceiverGoes(t *testing.T) {
	lines := captureOutput(t)
	var term bytes.Buffer
	w := newProviderOutputWriter(&term, osTestProvider(), nil)
	_, _ = w.Write([]byte("panic: half"))
	assert.Empty(t, term.String(), "held until the line ends")
	SetProviderOutput(nil)
	_, _ = w.Write([]byte(" a line\n"))
	assert.Empty(t, lines())
	assert.Equal(t, "panic: half a line\n", term.String())
}

func TestProviderOutputBoundsALineWithoutEnd(t *testing.T) {
	lines := captureOutput(t)
	w := newProviderOutputWriter(nil, osTestProvider(), nil)
	_, _ = w.Write([]byte(strings.Repeat("x", maxPendingLine+10)))
	got := lines()
	require.Len(t, got, 1)
	assert.Len(t, got[0].line, maxPendingLine+10)
}
