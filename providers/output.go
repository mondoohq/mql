// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"bytes"
	"io"
	"os/exec"
	"sync"
	"sync/atomic"
)

// ProviderOutputFunc receives one line a provider process wrote to its
// standard error, without the line ending. That is the provider's log, plus
// anything else it prints there, such as a panic. The line is only valid
// during the call. It returns whether the line also goes on to the terminal
// (and to the record of recent provider output kept for crash reports).
type ProviderOutputFunc func(p ProviderProcess, line []byte) (toTerminal bool)

var providerOutput atomic.Pointer[ProviderOutputFunc]

// SetProviderOutput sends every line provider processes write to their
// standard error to f, which decides whether the terminal gets it as well,
// until it is called again with nil. A support bundle uses it to keep
// provider logs in its own log file, without showing the terminal lines a
// provider printed only because the bundle raised its log level. The writer
// a provider's output goes to is fixed when the provider starts, which for
// the provider of the connection is before the bundle exists.
//
// f is called from the goroutines that read provider output, one per
// provider process, so it must be safe for concurrent use. It must not block:
// a provider whose output is not read stalls when its pipe fills.
func SetProviderOutput(f ProviderOutputFunc) {
	if f == nil {
		providerOutput.Store(nil)
		return
	}
	providerOutput.Store(&f)
}

// providerOutputWriter is the standard error writer of one provider process.
// While no ProviderOutputFunc is set it passes everything through to next
// unchanged. While one is set, it hands the function each complete line and
// passes on to next the lines the function keeps for the terminal.
type providerOutputWriter struct {
	next io.Writer
	name string
	id   string
	ver  string
	// cmd is the provider process's command; its Process is set by the time
	// go-plugin starts reading the process's output.
	cmd *exec.Cmd

	mu sync.Mutex
	// pending is the start of a line whose end has not been written yet,
	// held back from next until the line is complete.
	pending bytes.Buffer
}

func newProviderOutputWriter(next io.Writer, p *Provider, cmd *exec.Cmd) *providerOutputWriter {
	w := &providerOutputWriter{next: next, cmd: cmd}
	if p != nil && p.Provider != nil {
		w.name, w.id, w.ver = p.Name, p.ID, p.Version
	}
	return w
}

// maxPendingLine bounds a line held while waiting for its end, so a
// provider printing without newlines cannot grow it without limit. It
// matches go-plugin's default buffer for reading a provider's output.
const maxPendingLine = 64 * 1024

// Write never returns an error: go-plugin ignores it, and a terminal that
// cannot be written to must not stop provider output from being read.
func (w *providerOutputWriter) Write(p []byte) (int, error) {
	n := len(p)
	f := providerOutput.Load()
	w.mu.Lock()
	defer w.mu.Unlock()
	if f == nil {
		// A line started while output was copied, now ending after the
		// function was removed, still belongs on the terminal.
		if w.pending.Len() > 0 {
			w.toNext(w.pending.Bytes())
			w.pending.Reset()
		}
		w.toNext(p)
		return n, nil
	}
	// go-plugin writes a line and its newline in two calls, so a line is
	// handed on once its newline arrives.
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			w.pending.Write(p)
			if w.pending.Len() > maxPendingLine {
				w.emit(*f)
			}
			break
		}
		w.pending.Write(p[:i+1])
		w.emit(*f)
		p = p[i+1:]
	}
	return n, nil
}

// emit hands the pending line to f and, if f keeps it for the terminal,
// writes it to next with its original line ending.
func (w *providerOutputWriter) emit(f ProviderOutputFunc) {
	line := w.pending.Bytes()
	if f(w.process(), bytes.TrimRight(line, "\r\n")) {
		w.toNext(line)
	}
	w.pending.Reset()
}

func (w *providerOutputWriter) toNext(p []byte) {
	if w.next != nil && len(p) > 0 {
		_, _ = w.next.Write(p)
	}
}

func (w *providerOutputWriter) process() ProviderProcess {
	proc := ProviderProcess{Name: w.name, ID: w.id, Version: w.ver}
	if w.cmd != nil && w.cmd.Process != nil {
		proc.Pid = w.cmd.Process.Pid
	}
	return proc
}
