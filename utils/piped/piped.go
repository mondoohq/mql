// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package piped

import (
	"io"
	"os"

	"github.com/rs/zerolog/log"
)

// IsPipe reports whether standard input is a pipe or a non-empty file. It never
// reads or waits. A pipe counts even if nothing was written to it: services, CI
// runners and ssh sessions often inherit one that stays open without data, so
// true does not mean that input was sent.
func IsPipe() bool {
	// when we run the following command, the detection differs between macos and linux
	// cat options.json | mondoo scan
	// for macos, we get isNamedPipe=false, isTerminal=false, size > 0
	// but this only applies to direct terminal execution, for the same command in a bash file, we get
	// for macos bash script, we get isNamedPipe=true, isTerminal=false, size > 0
	// for linux, we get isNamedPipe=true, isTerminal=false, size=0
	// Therefore we always want to check for file size if we detected its not a terminal
	// If we are not checking for fi.Size() > 0 even a run inside of a bash script turn out
	// to be pipes, therefore we need to verify that there is some data available at the pipe
	// also read https://web.archive.org/web/20221204144717/https://flaviocopes.com/go-shell-pipes/
	fi, err := os.Stdin.Stat()
	if err != nil {
		// A process can start without a standard input, or with a closed one.
		// Stat returns an error for both: a nil *os.File is os.ErrInvalid.
		log.Debug().Err(err).Msg("standard input is not available")
		return false
	}
	isTerminal := (fi.Mode() & os.ModeCharDevice) == os.ModeCharDevice
	isNamedPipe := (fi.Mode() & os.ModeNamedPipe) == os.ModeNamedPipe
	log.Debug().Bool("isTerminal", isTerminal).Bool("isNamedPipe", isNamedPipe).Int64("size", fi.Size()).Msg("check if we got the data from pipe")
	return isNamedPipe || (!isTerminal && fi.Size() > 0)
}

// LoadDataFromPipe reads standard input until it ends, on every platform. It
// returns false if IsPipe does, or if reading fails.
//
// Only call it when the user asked for standard input, for example with
// `--inventory-file -`. It waits for as long as the other end of the pipe stays
// open, so it must not be used to find out whether there is any input.
func LoadDataFromPipe() ([]byte, bool) {
	if !IsPipe() {
		return nil, false
	}

	log.Debug().Msg("read data from stdin pipe")
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		log.Error().Err(err).Msg("could not read from pipe")
		return nil, false
	}
	return data, true
}
